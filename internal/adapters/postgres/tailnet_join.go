package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (tx *tenantTx) PrepareTailnetWork(ctx context.Context, op model.Operation, server, account work.ID) error {
	if tx.store.role != API || op.Action != "planServerAdd" || op.Scope != tx.session.scope.Ref() ||
		op.Scope.OrganizationID == (work.ID{}) || tx.session.scope.Subject().Kind() != model.SubjectHuman {
		return errcode.AUTH002
	}
	generation, err := tx.queries.TailnetPlanAccount(ctx, sqlgen.TailnetPlanAccountParams{
		OrgID: tx.org(), ID: postgresID(account),
	})
	if err != nil {
		return errorsOrNotFoundCode(err, "could not bind approved tailnet account")
	}
	operation := work.ID(op.ID)
	secret := providerWorkID(operation, "tailnet-join")
	name := "TAILNET_JOIN_" + strings.ToUpper(hex.EncodeToString(operation[:]))
	if err := tx.queries.EnsureTunnelConnectorSecret(ctx, sqlgen.EnsureTunnelConnectorSecretParams{
		OrgID: tx.org(), ID: postgresID(secret), SecretKey: name,
	}); err != nil {
		return databaseError("could not allocate tailnet material reference", err)
	}
	material, err := json.Marshal(ProviderMaterialBinding{
		Step: 1, Account: account, Target: server, Generation: 1,
		Version:   ports.SecretVersionRef{SecretID: secret, VersionID: providerWorkID(operation, "tailnet-join-version"), Purpose: "tailnet-join"},
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond),
	})
	if err != nil {
		return err
	}
	return configurationWrite(tx.queries.BindTailnetServerWork(ctx, sqlgen.BindTailnetServerWorkParams{
		OrgID: tx.org(), OperationID: postgresID(operation), AccountID: postgresID(account), AccountGeneration: generation, Material: material,
	}))
}

func (s *IdentityStore) AdmitTailnetJoin(ctx context.Context, scope ports.TenantScope, session ports.HumanSession,
	server work.ID, operation model.OperationID, evidence ports.StepUpToken, stepUp ports.StepUpAuthenticator,
) (ports.TailnetJoinAdmission, error) {
	var grant ports.TailnetJoinAdmission
	ref := scope.Ref()
	if scope.Kind() != work.ScopeOrganization || scope.Subject().Kind() != model.SubjectHuman || session.Subject != scope.Subject().ID() ||
		server == (work.ID{}) || operation == (model.OperationID{}) || stepUp == nil {
		return grant, errcode.AUTH002
	}
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		row, err := db.queries.TailnetJoinAuthority(ctx, sqlgen.TailnetJoinAuthorityParams{
			OrgID: db.org(), InstallationID: postgresID(ref.InstallationID), ServerID: postgresID(server), OperationID: postgresID(work.ID(operation)),
		})
		if err != nil {
			return errorsOrNotFoundCode(err, "could not resolve tailnet join authority")
		}
		if !row.Authorized || model.SubjectID(row.ActorID.Bytes) != session.Subject {
			return errcode.RES001
		}
		switch {
		case row.ClaimedAt.Valid || row.AdmissionID.Valid:
			return errcode.PLAN002
		case !row.ExpiresAt.Valid:
			return errcode.RES002
		case !row.ExpiresAt.Time.After(time.Now()):
			return errcode.PLAN002
		}
		if _, err := stepUp.ConsumeInTx(ctx, tx, session, plans.TailnetJoinIntent(ref, server, operation), evidence); err != nil {
			return err
		}
		nonce, err := (id.Random{}).New()
		if err != nil {
			return err
		}
		count, err := db.queries.AdmitTailnetJoin(ctx, sqlgen.AdmitTailnetJoinParams{
			OrgID: db.org(), OperationID: postgresID(work.ID(operation)), ServerID: postgresID(server), ActorID: row.ActorID,
			AdmissionID: postgresID(nonce), ExpiresAt: timestamp(tailnetAdmissionExpiry(row.ExpiresAt.Time)),
		})
		if err != nil {
			return databaseError("could not record tailnet admission", err)
		}
		if count != 1 {
			return errcode.PLAN002
		}
		if err := s.AppendInTx(ctx, tx, ports.AuditRecord{
			SubjectID: session.Subject, RequestID: ports.RequestIDFromContext(ctx), Action: "issueTailnetJoin", OperationID: operation,
		}); err != nil {
			return err
		}
		grant = ports.TailnetJoinAdmission{Organization: ref.OrganizationID, Operation: operation, ID: nonce}
		return nil
	})
	return grant, err
}

type TailnetCiphertext struct {
	Version ports.SecretVersionRef
	Payload ports.StorageCiphertext
	Expires time.Time
}

func (store *Store) TakeTailnetJoin(ctx context.Context, grant ports.TailnetJoinAdmission) (TailnetCiphertext, error) {
	var result TailnetCiphertext
	err := store.inWorkerTx(ctx, grant.Organization, func(_ pgx.Tx, q *sqlgen.Queries) error {
		if err := q.ShareTrustLock(ctx, postgresID(store.installation)); err != nil {
			return databaseError("could not lock tailnet join trust", err)
		}
		row, err := q.TakeTailnetJoin(ctx, sqlgen.TakeTailnetJoinParams{
			OrgID: postgresID(grant.Organization), OperationID: postgresID(work.ID(grant.Operation)),
			AdmissionID: postgresID(grant.ID), InstallationID: postgresID(store.installation),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.PLAN002
		}
		if err != nil {
			return databaseError("could not claim sealed tailnet join", err)
		}
		result = TailnetCiphertext{Version: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: row.VersionID.Bytes, Purpose: "tailnet-join"},
			Payload: ports.StorageCiphertext{KeyID: row.KeyID, Data: row.Ciphertext}, Expires: row.ExpiresAt.Time}
		return nil
	})
	return result, err
}

type TailnetWork struct {
	Server, Account ports.ID
	Tailnet         string
	Credential      ports.SecretVersionRef
	Payload         ports.StorageCiphertext
	CheckSend       ports.ProviderSendCheck
}

const tailnetAttemptWindow = 11 * time.Minute

type TailnetWorkNotice struct {
	Digest          ports.Digest
	Found, Complete bool
	RetryAfter      time.Duration
}

type TailnetRetry time.Duration

func (TailnetRetry) Error() string                   { return errcode.PROVIDER002.Error() }
func (retry TailnetRetry) RetryAfter() time.Duration { return time.Duration(retry) }

func (store *Store) TailnetWorkStep(ctx context.Context, key ports.StepKey) (TailnetWorkNotice, error) {
	var notice TailnetWorkNotice
	err := store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.LoadTailnetWork(ctx, loadTailnetWorkParams(key))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not identify approved tailnet work", err)
		}
		if key.Step != 1 {
			return errcode.WORK003
		}
		notice.Found = true
		notice.Complete = row.FinishedAt.Valid
		if row.Phase == sqlgen.OperationPhaseHeld {
			notice.Complete, notice.RetryAfter, err = store.resumeTailnetWork(ctx, q, key, row)
			if err != nil {
				return err
			}
		}
		hash := sha256.New()
		_, _ = hash.Write([]byte("codename/provider-tailnet-work/v1"))
		_, _ = hash.Write(row.OPlanDigest)
		_, _ = hash.Write(row.Material)
		copy(notice.Digest[:], hash.Sum(nil))
		return nil
	})
	return notice, err
}

func tailnetAttemptWait(row sqlgen.LoadTailnetWorkRow) time.Duration {
	if row.Recorded || !row.AttemptStartedAt.Valid {
		return 0
	}
	return max(row.AttemptStartedAt.Time.Add(tailnetAttemptWindow).Sub(row.DatabaseNow.Time), 0)
}

func (store *Store) resumeTailnetWork(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, row sqlgen.LoadTailnetWorkRow) (bool, time.Duration, error) {
	if row.Reason.String != "result-unknown" || !row.AttemptStartedAt.Valid {
		return true, 0, nil
	}
	if wait := tailnetAttemptWait(row); wait > 0 {
		return false, wait, nil
	}
	if _, err := store.lockOperation(ctx, q, key); err != nil {
		return false, 0, err
	}
	count, err := q.ResumeTailnetProviderWork(ctx, sqlgen.ResumeTailnetProviderWorkParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID)),
		TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration)), InstallationID: postgresID(store.installation),
	})
	return count == 0, 0, databaseError("could not resume expired tailnet provider attempt", err)
}

func loadTailnetWorkParams(key ports.StepKey) sqlgen.LoadTailnetWorkParams {
	return sqlgen.LoadTailnetWorkParams{OrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID))}
}

func (store *Store) BeginTailnetWork(ctx context.Context, lease ports.LeaseFence) (TailnetWork, bool, error) {
	var result TailnetWork
	var ready bool
	var retry time.Duration
	var send providerSendApproval
	key := lease.Key
	err := store.inWorkerTx(ctx, key.OrganizationID, func(raw pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.fencedTailnetWork(ctx, q, lease)
		if err != nil {
			return err
		}
		if !row.Authorized {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "policy-changed")
		}
		active, err := tailnetWorkPrincipal(ctx, q, key, row)
		if err != nil {
			return err
		}
		if !active {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "principal-revoked")
		}
		retry = tailnetAttemptWait(row)
		if retry > 0 {
			return store.completeLocalStep(ctx, q, lease, ports.StepReceipt{
				WorkDigest: lease.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeUnknown},
			})
		}
		result = TailnetWork{Server: row.ServerID.Bytes, Account: row.AccountID.Bytes, Tailnet: row.ProviderAccountID,
			Credential: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: row.CredentialVersionID.Bytes, Purpose: "provider-tailscale"},
			Payload:    ports.StorageCiphertext{KeyID: row.KeyID.String, Data: row.Ciphertext}}
		ready = true
		if row.Recorded {
			return nil
		}
		if _, err := markProviderAttempt(ctx, q, key); err != nil {
			return err
		}
		return send.bind(ctx, raw, store.installation, key.OrganizationID, row.AccountID.Bytes)
	})
	if err == nil && retry > 0 {
		err = TailnetRetry(retry)
	}
	if err == nil && ready && send.pid != 0 {
		result.CheckSend = send.committed(store)
	}
	return result, ready, err
}

func (store *Store) fencedTailnetWork(ctx context.Context, q *sqlgen.Queries, lease ports.LeaseFence) (sqlgen.LoadTailnetWorkRow, error) {
	step, err := store.lockStep(ctx, q, lease.Key)
	if err != nil {
		return sqlgen.LoadTailnetWorkRow{}, err
	}
	if !sameLease(step, lease) {
		return sqlgen.LoadTailnetWorkRow{}, ErrFenceLost
	}
	row, err := q.LoadTailnetWork(ctx, loadTailnetWorkParams(lease.Key))
	if err != nil {
		return row, errorsOrNotFoundCode(err, "could not load fenced tailnet work")
	}
	return row, nil
}

func tailnetWorkPrincipal(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, row sqlgen.LoadTailnetWorkRow) (bool, error) {
	if err := q.BindIdentitySubject(ctx, row.PrincipalUserID); err != nil {
		return false, databaseError("could not bind tailnet work principal", err)
	}
	active, err := q.NotificationTestPrincipalActive(ctx, sqlgen.NotificationTestPrincipalActiveParams{
		ID: row.PrincipalUserID, OrgID: postgresID(key.OrganizationID),
	})
	return active, databaseError("could not verify tailnet work principal", err)
}

func markProviderAttempt(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (time.Time, error) {
	params := stepParams(key)
	started, err := q.BeginProviderAttempt(ctx, sqlgen.BeginProviderAttemptParams(params))
	return started.Time, databaseError("could not mark fenced provider attempt", err)
}

func (store *Store) ClearProviderAttempt(ctx context.Context, lease ports.LeaseFence) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		return clearUnsentProviderAttempt(ctx, q, lease)
	})
}

func clearUnsentProviderAttempt(ctx context.Context, q *sqlgen.Queries, lease ports.LeaseFence) error {
	step, err := q.LockStep(ctx, stepParams(lease.Key))
	if err != nil {
		return databaseError("could not lock unsent provider attempt", err)
	}
	if step.AgentID.Valid || !sameLease(step, lease) {
		return ErrFenceLost
	}
	if err := requireWrite(q.ClearProviderAttempt(ctx, sqlgen.ClearProviderAttemptParams(stepParams(lease.Key)))); err != nil {
		return err
	}
	return clearStepLease(ctx, q, lease, false)
}

func (store *Store) CompleteTailnetWork(ctx context.Context, lease ports.LeaseFence, outcome runtime.Outcome) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		if err := store.completeLocalStep(ctx, q, lease, ports.StepReceipt{
			WorkDigest: lease.WorkDigest, Result: runtime.Receipt{Outcome: outcome},
		}); err != nil {
			return err
		}
		if outcome == runtime.OutcomeObserved {
			return settleStep(ctx, q, lease.Key, sqlgen.OperationPhaseSucceeded, "")
		}
		return nil
	})
}

func tailnetAdmissionExpiry(expires time.Time) time.Time {
	if next := time.Now().Add(30 * time.Second); next.Before(expires) {
		return next
	}
	return expires
}
