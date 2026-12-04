package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

func recoveryOrganizations(ctx context.Context, tx pgx.Tx, installation work.ID) ([]work.ID, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM organizations WHERE installation_id=$1 ORDER BY id`, postgresID(installation))
	if err != nil {
		return nil, databaseError("could not list recovery organizations", err)
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[work.ID])
	return orgs, databaseError("could not read recovery organizations", err)
}

func (tx *recoveryTx) collectRecoveryTargets(ctx context.Context) error {
	orgs, err := recoveryOrganizations(ctx, tx.tx, tx.current.Installation)
	if err != nil {
		return err
	}
	for _, org := range orgs {
		if err := tx.markRecoveryOrganization(ctx, org); err != nil {
			return err
		}
	}
	return nil
}

func (tx *recoveryTx) markRecoveryOrganization(ctx context.Context, org work.ID) error {
	scoped, install := postgresID(org), postgresID(tx.current.Installation)
	if err := sqlgen.New(tx.tx).BindIdentityOrganization(ctx, scoped); err != nil {
		return databaseError("could not bind recovery organization", err)
	}
	_, err := tx.tx.Exec(ctx, `WITH disabled AS (
		UPDATE provider_accounts SET active=false WHERE org_id=$2 AND active RETURNING id
	)
	INSERT INTO recovery_targets (installation_id,target_kind,org_id,target_id)
	SELECT $1::uuid,'node',$2::uuid,id FROM agents WHERE org_id=$2 AND revoked_at IS NULL
	UNION ALL SELECT $1::uuid,'provider',$2::uuid,id FROM disabled
	ON CONFLICT (installation_id,target_kind,org_id,target_id) DO NOTHING`, install, scoped)
	return databaseError("could not record restored targets", err)
}

type recoveryTargetRow struct {
	Ref    recovery.TargetRef
	Reason *string
}

func readRecoveryTargets(ctx context.Context, tx pgx.Tx, installation work.ID) ([]recoveryTargetRow, error) {
	rows, err := tx.Query(ctx, `SELECT target_kind,org_id,target_id,exclusion_reason FROM recovery_targets
		WHERE installation_id=$1 ORDER BY target_kind,org_id,target_id`, postgresID(installation))
	if err != nil {
		return nil, databaseError("could not list recovery targets", err)
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (recoveryTargetRow, error) {
		var target recoveryTargetRow
		err := row.Scan(&target.Ref.Kind, &target.Ref.Organization, &target.Ref.ID, &target.Reason)
		return target, err
	})
	return targets, databaseError("could not read recovery targets", err)
}

func recoveryTargetCompleted(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef) (bool, error) {
	if err := sqlgen.New(tx).BindIdentityOrganization(ctx, postgresID(ref.Organization)); err != nil {
		return false, databaseError("could not bind recovery target organization", err)
	}
	var completed bool
	var err error
	switch ref.Kind {
	case recovery.NodeTarget:
		// Targets are captured before the fence advances the generation.
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM agents
			WHERE org_id=$1 AND id=$2 AND trust_generation=$3 AND revoked_at IS NULL)`,
			postgresID(ref.Organization), postgresID(ref.ID), state.Generation).Scan(&completed)
	case recovery.ProviderTarget:
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM provider_accounts WHERE org_id=$1 AND id=$2 AND active)
			OR EXISTS (SELECT FROM provider_account_revocations WHERE (org_id,account_id,installation_id)=($1,$2,$3))`,
			postgresID(ref.Organization), postgresID(ref.ID), postgresID(state.Installation)).Scan(&completed)
	default:
		return false, recovery.ErrRestore
	}
	return completed, databaseError("could not read recovery target completion", err)
}

func recoveryProgress(ctx context.Context, tx pgx.Tx, state recovery.State) (recovery.Status, error) {
	status := recovery.Status{Cause: state.Cause, Stage: state.Stage, Generation: state.Generation, Emergency: state.Emergency,
		Targets: []recovery.TargetStatus{}}
	targets, err := readRecoveryTargets(ctx, tx, state.Installation)
	if err != nil {
		return status, err
	}
	status.CanAdvance, err = canAdvanceRecoveryStage(ctx, tx, state)
	if err != nil {
		return status, err
	}
	for _, target := range targets {
		result, err := recoveryTargetStatus(ctx, tx, state, target)
		if err != nil {
			return status, err
		}
		if target.Ref.Kind.Stage() == state.Stage && result.State == recovery.TargetPending {
			status.CanAdvance = false
		}
		status.Targets = append(status.Targets, result)
	}
	return status, nil
}

func recoveryTargetStatus(ctx context.Context, tx pgx.Tx, state recovery.State, target recoveryTargetRow) (recovery.TargetStatus, error) {
	result := recovery.TargetStatus{Ref: target.Ref.Reference(), State: recovery.TargetPending}
	if target.Reason != nil {
		result.State, result.Reason = recovery.TargetExcluded, *target.Reason
		return result, nil
	}
	if state.Stage == recovery.AwaitingCheckpoint || state.Stage == recovery.CheckpointUnavailable || state.Stage == recovery.AwaitingFence {
		return result, nil
	}
	completed, err := recoveryTargetCompleted(ctx, tx, state, target.Ref)
	if completed {
		result.State = recovery.TargetComplete
	}
	return result, err
}

func canAdvanceRecoveryStage(ctx context.Context, tx pgx.Tx, state recovery.State) (bool, error) {
	switch state.Stage {
	case recovery.AwaitingNodes, recovery.AwaitingProviders:
		return true, nil
	case recovery.AwaitingAdministrator:
		return administratorRecovered(ctx, tx, state)
	case recovery.AwaitingCheckpoint, recovery.CheckpointUnavailable, recovery.AwaitingFence, recovery.AwaitingUnlock, recovery.Unlocked:
		return false, nil
	default:
		return false, recovery.ErrRestore
	}
}

func administratorRecovered(ctx context.Context, tx pgx.Tx, state recovery.State) (bool, error) {
	q := sqlgen.New(tx)
	org, err := q.OwnerOrganization(ctx, postgresID(state.Installation))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, databaseError("could not read recovery owner organization", err)
	}
	if err := q.BindIdentityOrganization(ctx, org); err != nil {
		return false, databaseError("could not bind recovery administrator scope", err)
	}
	var completed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM human_sessions h
		JOIN memberships m ON m.org_id=$1 AND m.user_id=h.user_id
		JOIN users u ON u.id=h.user_id AND u.installation_id=$2
		WHERE m.revoked_at IS NULL AND u.disabled_at IS NULL AND h.revoked_at IS NULL
		AND h.trust_generation=$3 AND h.expires_at>clock_timestamp() AND h.recent_mfa_at IS NOT NULL)`,
		org, postgresID(state.Installation), state.Generation).Scan(&completed)
	return completed, databaseError("could not check restored administrator session", err)
}

func (s *RecoveryStore) Status(ctx context.Context, installation work.ID) (recovery.Status, error) {
	var result recovery.Status
	err := s.store.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
			return databaseError("could not bind recovery status", err)
		}
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		result, err = recoveryProgress(ctx, tx, state)
		return err
	})
	return result, err
}

func (s *RecoveryStore) Exclude(ctx context.Context, installation work.ID, ref recovery.TargetRef, reason string) error {
	reason = strings.TrimSpace(reason)
	if !ref.Valid() || !validExclusionReason(reason) {
		return recovery.ErrRestore
	}
	return s.lock(ctx, installation, func(tx pgx.Tx) error {
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		if state.Stage != ref.Kind.Stage() {
			return recovery.ErrRestore
		}
		if err := lockRecoveryTarget(ctx, tx, installation, ref); err != nil {
			return err
		}
		return excludeRecoveryTarget(ctx, tx, state, ref, reason)
	})
}

// HandOver closes the provider target's result-unknown recovery-provider-reissue by manual handover
// (D-057 correction): the operator takes over the provider-side value with an audited reason, the
// account stays inactive, and the target can then be excluded.
func (s *RecoveryStore) HandOver(ctx context.Context, installation work.ID, ref recovery.TargetRef, reason string) error {
	reason = strings.TrimSpace(reason)
	if !ref.Valid() || ref.Kind != recovery.ProviderTarget || !validExclusionReason(reason) {
		return recovery.ErrRestore
	}
	return s.lock(ctx, installation, func(tx pgx.Tx) error {
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		if state.Stage != ref.Kind.Stage() {
			return recovery.ErrRestore
		}
		if err := lockRecoveryTarget(ctx, tx, installation, ref); err != nil {
			return err
		}
		return handOverProviderReissue(ctx, tx, state, ref, reason)
	})
}

func validExclusionReason(reason string) bool {
	return utf8.ValidString(reason) && utf8.RuneCountInString(reason) >= 1 &&
		utf8.RuneCountInString(reason) <= 200 && !strings.ContainsFunc(reason, unicode.IsControl)
}

func excludeRecoveryTarget(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef, reason string) error {
	install, org, target := postgresID(state.Installation), postgresID(ref.Organization), postgresID(ref.ID)
	var excluded *time.Time
	err := tx.QueryRow(ctx, `SELECT excluded_at FROM recovery_targets
		WHERE installation_id=$1 AND target_kind=$2 AND org_id=$3 AND target_id=$4`, install, ref.Kind, org, target).Scan(&excluded)
	if errors.Is(err, pgx.ErrNoRows) {
		return recovery.ErrRestore
	}
	if err != nil {
		return databaseError("could not read target exclusion", err)
	}
	if excluded != nil {
		return nil
	}
	completed, err := recoveryTargetCompleted(ctx, tx, state, ref)
	if err != nil || completed {
		return errors.Join(recovery.ErrRestore, err)
	}
	if ref.Kind == recovery.ProviderTarget {
		if err := checkProviderReissueBeforeExclusion(ctx, tx, state, ref); err != nil {
			return err
		}
	}
	if err := deactivateExcludedTarget(ctx, tx, state, ref); err != nil {
		return err
	}
	marked, err := tx.Exec(ctx, `UPDATE recovery_targets SET excluded_at=clock_timestamp(), exclusion_reason=$5
		WHERE installation_id=$1 AND target_kind=$2 AND org_id=$3 AND target_id=$4 AND excluded_at IS NULL`,
		install, ref.Kind, org, target, reason)
	if err != nil {
		return databaseError("could not exclude recovery target", err)
	}
	if marked.RowsAffected() != 1 {
		return recovery.ErrRestore
	}
	return auditRecoveryExclusion(ctx, tx, state, ref, reason)
}

func lockRecoveryTarget(ctx context.Context, tx pgx.Tx, installation work.ID, ref recovery.TargetRef) error {
	key := "codename.recovery-target:" + installation.String() + ":" + string(ref.Kind) + ":" + ref.ID.String()
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key)
	return databaseError("could not lock recovery target", err)
}

func checkProviderReissueBeforeExclusion(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef) error {
	var pending bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM operations o JOIN change_plans p
		ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
		WHERE o.org_id=$1 AND o.trust_generation=$2 AND o.action='recovery-provider-reissue'
		AND p.typed_input#>>'{providerMaterial,account}'=$3
		AND o.phase NOT IN ('Succeeded','Failed','Cancelled','PartiallyApplied'))`,
		postgresID(ref.Organization), state.Generation, ref.ID.String()).Scan(&pending)
	if err != nil {
		return databaseError("could not check outstanding provider recovery operation", err)
	}
	if pending {
		return recovery.ErrRestore
	}
	return nil
}

// manualHandover is the failure class of a reissue closed by manual handover.
const manualHandover = "external_manual_handover"

// recoveryReissueOfAccount joins operations o to plans p for the account's reissues of the generation.
const recoveryReissueOfAccount = `(p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
	AND o.org_id=$1 AND o.trust_generation=$2 AND o.action='recovery-provider-reissue'
	AND p.typed_input#>>'{providerMaterial,account}'=$3`

func handOverProviderReissue(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef, reason string) error {
	install, org, target := postgresID(state.Installation), postgresID(ref.Organization), postgresID(ref.ID)
	var excluded *time.Time
	err := tx.QueryRow(ctx, `SELECT excluded_at FROM recovery_targets
		WHERE installation_id=$1 AND target_kind=$2 AND org_id=$3 AND target_id=$4`, install, ref.Kind, org, target).Scan(&excluded)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && excluded != nil {
		return recovery.ErrRestore
	}
	if err != nil {
		return databaseError("could not read handover target", err)
	}
	completed, err := recoveryTargetCompleted(ctx, tx, state, ref)
	if err != nil || completed {
		return errors.Join(recovery.ErrRestore, err)
	}
	rows, err := tx.Query(ctx, `UPDATE operations o SET phase='Failed', reason=NULL, retry_at=NULL, failure_class=$4,
		finished_at=clock_timestamp() FROM change_plans p WHERE `+recoveryReissueOfAccount+`
		AND o.phase='Held' AND o.reason='result-unknown' RETURNING o.id`, org, state.Generation, ref.ID.String(), manualHandover)
	if err != nil {
		return databaseError("could not close result-unknown provider reissue", err)
	}
	closed, err := pgx.CollectRows(rows, pgx.RowTo[work.ID])
	if err != nil {
		return databaseError("could not read closed provider reissue", err)
	}
	// Another reissue still in flight keeps the account; a resumed attempt wins over the handover.
	var pending, handedOver bool
	err = tx.QueryRow(ctx, `SELECT coalesce(bool_or(o.phase NOT IN ('Succeeded','Failed','Cancelled','PartiallyApplied')),false),
		coalesce(bool_or(o.failure_class=$4),false) FROM operations o JOIN change_plans p ON `+recoveryReissueOfAccount,
		org, state.Generation, ref.ID.String(), manualHandover).Scan(&pending, &handedOver)
	switch {
	case err != nil:
		return databaseError("could not recheck provider reissue", err)
	case pending || len(closed) == 0 && !handedOver:
		return recovery.ErrRestore
	case len(closed) == 0:
		return nil
	}
	return auditRecoveryTarget(ctx, tx, state, ref, "restore.handover",
		map[string]any{"reason": reason, "operations": closed})
}

func deactivateExcludedTarget(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef) error {
	org, target := postgresID(ref.Organization), postgresID(ref.ID)
	switch ref.Kind {
	case recovery.NodeTarget:
		node := revocationTarget{"agents", "org_id=$1 AND id=$2 AND trust_generation<$3", "revoked_at"}
		revoked, err := node.revoke(ctx, tx, nil, []any{org, target, state.Generation})
		if err != nil || !revoked {
			return errors.Join(recovery.ErrRestore, databaseError("could not revoke excluded node", err))
		}
		return nil
	case recovery.ProviderTarget:
		_, err := tx.Exec(ctx, `UPDATE provider_accounts SET active=false WHERE org_id=$1 AND id=$2`, org, target)
		return databaseError("could not keep excluded provider inactive", err)
	default:
		return recovery.ErrRestore
	}
}

func auditRecoveryExclusion(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef, reason string) error {
	return auditRecoveryTarget(ctx, tx, state, ref, "restore.exclude", map[string]any{"reason": reason})
}

// auditRecoveryTarget records a local operator decision on a target in the installation audit and the
// target organization's audit.
func auditRecoveryTarget(ctx context.Context, tx pgx.Tx, state recovery.State, ref recovery.TargetRef, action string,
	fields map[string]any,
) error {
	request, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	fields["target"], fields["stage"], fields["trustGeneration"] = ref.Reference(), state.Stage, state.Generation
	safe, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	if err := sqlgen.New(tx).WriteInstallationAudit(ctx, sqlgen.WriteInstallationAuditParams{
		InstallationID: postgresID(state.Installation), RequestID: postgresID(request), Action: action, Decision: "allowed", SafeFields: safe,
	}); err != nil {
		return databaseError("could not audit recovery target decision", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,request_id,action,result,safe_fields)
		VALUES ($1,$2,$2,$3,'completed',$4)`, postgresID(ref.Organization), postgresID(request), action, safe)
	return databaseError("could not audit organization recovery target decision", err)
}

func (s *RecoveryStore) Continue(ctx context.Context, installation work.ID) (recovery.Status, error) {
	var result recovery.Status
	err := s.lock(ctx, installation, func(tx pgx.Tx) error {
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		result, err = recoveryProgress(ctx, tx, state)
		if err != nil {
			return err
		}
		next := followingRecoveryStage(state.Stage)
		if !result.CanAdvance || next == "" {
			return recovery.ErrRestore
		}
		advanced := state
		advanced.Stage = next
		locked := recoveryTx{tx: tx, current: state}
		if err := locked.SaveRecoveryState(ctx, advanced); err != nil {
			return err
		}
		if err := auditRecoveryAdvance(ctx, tx, state, advanced); err != nil {
			return err
		}
		result, err = recoveryProgress(ctx, tx, advanced)
		return err
	})
	return result, err
}

func auditRecoveryAdvance(ctx context.Context, tx pgx.Tx, current, next recovery.State) error {
	return writeCheckpointAudit(ctx, tx, current.Installation, "restore.continue",
		map[string]any{"from": current.Stage, "stage": next.Stage, "trustGeneration": next.Generation})
}

func followingRecoveryStage(stage recovery.Stage) recovery.Stage {
	switch stage {
	case recovery.AwaitingAdministrator:
		return recovery.AwaitingNodes
	case recovery.AwaitingNodes:
		return recovery.AwaitingProviders
	case recovery.AwaitingProviders:
		return recovery.AwaitingUnlock
	case recovery.AwaitingCheckpoint, recovery.CheckpointUnavailable, recovery.AwaitingFence, recovery.AwaitingUnlock, recovery.Unlocked:
		return ""
	default:
		return ""
	}
}
