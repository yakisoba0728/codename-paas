package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	providerRevocationAudit = "provider-account.revoked"
	accountDeletionAudit    = "user-account.deleted"
)

func (tx *tenantTx) reviewCheckpointRevocation(ctx context.Context, action model.Action, subject pgtype.UUID,
	body fleetPlanInput, review *fleetReview,
) error {
	if strings.TrimSpace(body.Reason) == "" || utf8.RuneCountInString(body.Reason) > 512 {
		return errcode.REQ006
	}
	scope := tx.session.scope.Ref()
	installation := postgresID(scope.InstallationID)
	if err := tx.queries.ShareTrustLock(ctx, installation); err != nil {
		return databaseError("could not lock checkpoint approval trust", err)
	}
	var blocked bool
	if action == model.PlanProviderAccountRevoke {
		ref := recovery.TargetRef{Kind: recovery.ProviderTarget, Organization: scope.OrganizationID, ID: subject.Bytes}
		if err := lockRecoveryTarget(ctx, tx.raw, scope.InstallationID, ref); err != nil {
			return err
		}
		err := tx.raw.QueryRow(ctx, `SELECT a.name,a.generation,EXISTS (SELECT FROM provider_account_revocations r
			WHERE (r.installation_id,r.org_id,r.account_id)=($1,a.org_id,a.id))
			FROM provider_accounts a WHERE a.org_id=$2 AND a.id=$3`, installation, tx.org(), subject).
			Scan(&review.name, &review.current, &blocked)
		if err != nil {
			return requiredLookupError(err)
		}
	} else {
		var err error
		review.current, blocked, err = tx.reviewCheckpointUser(ctx, installation, subject)
		if err != nil {
			return err
		}
		review.name = work.ID(subject.Bytes).String()
	}
	if blocked {
		if tx.applyingPlan {
			return errcode.PLAN003
		}
		return errcode.RES002
	}
	review.expected = review.current
	review.impact = "disruptive"
	review.differences = []ports.PlanDifferenceRecord{{Component: review.kind, Change: "replace", After: "Revoked"}}
	review.apply = func(ctx context.Context, plan model.ChangePlan) error {
		return tx.applyCheckpointRevocation(ctx, plan, subject, body.Reason)
	}
	return nil
}

func (tx *tenantTx) reviewCheckpointUser(ctx context.Context, installation, subject pgtype.UUID) (int64, bool, error) {
	if _, err := tx.raw.Exec(ctx, `SELECT set_config('app.user_delete_review','on',true)`); err != nil {
		return 0, false, databaseError("could not bind user deletion review", err)
	}
	var generation int64
	var deleted, another bool
	err := tx.raw.QueryRow(ctx, `SELECT u.credential_generation,
		EXISTS (SELECT FROM user_account_deletions d WHERE (d.installation_id,d.user_id)=(u.installation_id,u.id)),
		EXISTS (SELECT FROM memberships m JOIN users other ON other.id=m.user_id
			WHERE m.org_id=$2 AND m.role='admin' AND m.revoked_at IS NULL AND other.installation_id=$1
				AND other.disabled_at IS NULL AND other.id<>$3 AND NOT EXISTS (
					SELECT FROM user_account_deletions d WHERE (d.installation_id,d.user_id)=(other.installation_id,other.id)))
		FROM users u JOIN memberships m ON m.user_id=u.id
		JOIN installation_owners own ON (own.installation_id,own.org_id)=(u.installation_id,m.org_id)
		WHERE u.installation_id=$1 AND m.org_id=$2 AND u.id=$3`, installation, tx.org(), subject).
		Scan(&generation, &deleted, &another)
	_, resetErr := tx.raw.Exec(ctx, `SELECT set_config('app.user_delete_review','',true)`)
	if err != nil {
		return 0, false, requiredLookupError(err)
	}
	return generation, deleted || !another, databaseError("could not clear user deletion review", resetErr)
}

func (tx *tenantTx) applyCheckpointRevocation(ctx context.Context, plan model.ChangePlan, subject pgtype.UUID, reason string) error {
	proof := plans.AppliedRevocationFromContext(ctx)
	if work.ID(proof.Operation) == (work.ID{}) || work.ID(proof.MFA) == (work.ID{}) {
		return errcode.AUTH003
	}
	installation := postgresID(plan.Scope.InstallationID)
	operation, actor, challenge := postgresID(work.ID(proof.Operation)), postgresID(work.ID(plan.Subject)), postgresID(work.ID(proof.MFA))
	var stamp time.Time
	if err := tx.raw.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&stamp); err != nil {
		return err
	}
	action := providerRevocationAudit
	if plan.Action == model.PlanProviderAccountRevoke {
		if _, err := tx.raw.Exec(ctx, `UPDATE provider_accounts SET active=false
			WHERE (org_id,id)=($1,$2)`, tx.org(), subject); err != nil {
			return err
		}
		_, err := tx.raw.Exec(ctx, `INSERT INTO provider_account_revocations(installation_id,org_id,account_id,occurred_at,
				plan_id,plan_digest,operation_id,actor_id,mfa_challenge_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			installation, tx.org(), subject, stamp, postgresID(work.ID(plan.ID)), plan.Digest[:], operation, actor, challenge)
		if err != nil {
			return err
		}
	} else {
		action = accountDeletionAudit
		if err := permanentlyDisableCheckpointUser(ctx, tx.raw, installation, subject, stamp); err != nil {
			return err
		}
		_, err := tx.raw.Exec(ctx, `INSERT INTO user_account_deletions(installation_id,user_id,occurred_at,
				plan_id,plan_digest,operation_id,actor_id,mfa_challenge_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			installation, subject, stamp, postgresID(work.ID(plan.ID)), plan.Digest[:], operation, actor, challenge)
		if err != nil {
			return err
		}
	}
	safe, _ := json.Marshal(map[string]string{"reason": reason})
	_, err := tx.raw.Exec(ctx, `INSERT INTO audit_events(org_id,public_id,subject_actor,operation_id,plan_id,request_id,
		action,result,safe_fields) VALUES ($1,gen_random_uuid(),$2,$3,$4,$5,$6,'completed',$7)`,
		tx.org(), actor, operation, postgresID(work.ID(plan.ID)), postgresID(work.ID(tx.session.TraceID())), action, safe)
	return err
}

func permanentlyDisableCheckpointUser(ctx context.Context, tx pgx.Tx, installation, subject pgtype.UUID, at time.Time) error {
	if err := sqlgen.New(tx).BindIdentitySubject(ctx, subject); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `WITH deleted AS (UPDATE users SET disabled_at=coalesce(disabled_at,$3),
			credential_generation=credential_generation+1 WHERE (installation_id,id)=($1,$2) RETURNING id)
		UPDATE human_sessions SET revoked_at=$3 WHERE user_id IN (SELECT id FROM deleted) AND revoked_at IS NULL`, installation, subject, at)
	return err
}

func verifyApprovedCheckpointSource(ctx context.Context, tx pgx.Tx, installation work.ID, source checkpointRevocationSource,
	subject recovery.SubjectKey,
) error {
	install := postgresID(installation)
	var org, plan, operation, actor, challenge pgtype.UUID
	var digest []byte
	action, audit := model.PlanProviderAccountRevoke, providerRevocationAudit
	target := subject.ID
	var err error
	if source.kind == recovery.ProviderRevoked {
		row := tx.QueryRow(ctx, `SELECT r.org_id,r.plan_id,r.operation_id,r.actor_id,r.mfa_challenge_id,r.plan_digest
			FROM provider_account_revocations r JOIN provider_accounts a ON (a.org_id,a.id)=(r.org_id,r.account_id)
			WHERE (r.installation_id,r.org_id,r.account_id,r.occurred_at)=($1,$2,$3,$4)
			AND r.replay_sequence IS NULL AND NOT a.active`, install, postgresID(subject.Organization), postgresID(target), source.at)
		err = row.Scan(&org, &plan, &operation, &actor, &challenge, &digest)
	} else {
		action, audit, target = model.PlanUserAccountDelete, accountDeletionAudit, subject.User
		row := tx.QueryRow(ctx, `SELECT own.org_id,d.plan_id,d.operation_id,d.actor_id,d.mfa_challenge_id,d.plan_digest
			FROM user_account_deletions d JOIN users u ON (u.installation_id,u.id)=(d.installation_id,d.user_id)
			JOIN installation_owners own ON own.installation_id=d.installation_id
			WHERE (d.installation_id,d.user_id,d.occurred_at)=($1,$2,$3)
			AND d.replay_sequence IS NULL AND u.disabled_at IS NOT NULL`, install, postgresID(target), source.at)
		err = row.Scan(&org, &plan, &operation, &actor, &challenge, &digest)
	}
	if err != nil || len(digest) != len(work.Digest{}) {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	q := sqlgen.New(tx)
	if err := q.BindIdentityOrganization(ctx, org); err != nil {
		return err
	}
	intent, err := plans.ApplyIntent(model.ChangePlan{Digest: work.Digest(digest)}, plans.Metadata{
		Resource: ports.ScopedResource{Scope: model.ScopeRef{InstallationID: installation, OrganizationID: org.Bytes},
			Resource: work.ResourceRef{ID: target}},
	}, work.ID{})
	if err != nil {
		return recovery.ErrCheckpoint
	}
	var session pgtype.UUID
	err = tx.QueryRow(ctx, `SELECT a.principal_session_id FROM change_plans p JOIN operations o
			ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
		JOIN operation_authorizations a ON (a.org_id,a.operation_id)=(o.org_id,o.id)
		WHERE (p.org_id,p.id,o.id,p.actor_id,p.plan_digest,p.action,p.subject_id)=($1,$2,$3,$4,$5,$6,$7)
		AND p.actor_kind='human' AND p.phase='Applied' AND o.actor_id=p.actor_id AND a.principal_user_id=p.actor_id
		AND a.principal_session_id IS NOT NULL AND EXISTS (SELECT FROM audit_events log
			WHERE (log.org_id,log.plan_id,log.operation_id,log.subject_actor,log.action)=($1,$2,$3,$4,$8)
			AND log.result='completed')`, org, plan, operation, actor, digest, action, postgresID(target), audit).Scan(&session)
	if err != nil {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	if err := q.BindIdentitySession(ctx, session); err != nil {
		return err
	}
	var consumed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM mfa_consumptions
		WHERE (challenge_id,session_id,action,action_intent_digest)=($1,$2,'applyChangePlan',$3))`, challenge, session, intent.Digest[:]).Scan(&consumed)
	if err != nil || !consumed {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	return nil
}

func (tx *recoveryTx) replayPermanentCheckpointDenial(ctx context.Context, entry recovery.Checkpoint, subject recovery.SubjectKey) error {
	installation := postgresID(entry.Installation)
	if entry.Kind == recovery.ProviderRevoked {
		_, err := tx.tx.Exec(ctx, `INSERT INTO provider_account_revocations(installation_id,org_id,account_id,occurred_at,replay_sequence)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT (installation_id,org_id,account_id) DO NOTHING`,
			installation, postgresID(subject.Organization), postgresID(subject.ID), entry.At, entry.Sequence)
		return databaseError("could not replay provider account revocation", err)
	}
	if entry.Kind == recovery.AccountDeleted {
		user := postgresID(subject.User)
		result, err := tx.tx.Exec(ctx, `INSERT INTO user_account_deletions(installation_id,user_id,occurred_at,replay_sequence)
			VALUES ($1,$2,$3,$4) ON CONFLICT (installation_id,user_id) DO NOTHING`, installation, user, entry.At, entry.Sequence)
		if err != nil || result.RowsAffected() == 0 {
			return databaseError("could not replay user account deletion", err)
		}
		return databaseError("could not reapply deleted user credentials", permanentlyDisableCheckpointUser(ctx, tx.tx, installation, user, entry.At))
	}
	return recovery.ErrCheckpoint
}
