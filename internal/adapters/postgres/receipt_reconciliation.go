package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type heldReceiptCandidate struct {
	key     ports.StepKey
	binding heldRetryBinding
	phase   string
}

// ReconcileHeldReceipts gives already verified results another chance after a
// reports-only lock ends. A live receipt and reconciliation take the same locks.
func (store *Store) ReconcileHeldReceipts(ctx context.Context, scope model.TenantScope) error {
	if store.role != Worker || scope.Kind() != work.ScopeOrganization || scope.Subject().Kind() != model.SubjectSystem ||
		scope.Ref().InstallationID != store.installation {
		return ErrTenantScope
	}
	var candidates []heldReceiptCandidate
	err := store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		candidates, err = tx.(*tenantTx).heldReceiptCandidates(ctx)
		return err
	})
	if err != nil {
		return err
	}
	if err := store.releaseUnacceptedRuntimeDeliveries(ctx, scope.Ref().OrganizationID); err != nil {
		return err
	}
	for _, candidate := range candidates {
		err := store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			_, err := tx.(*tenantTx).settleStoredHeldReceipt(ctx, candidate.key, candidate.binding, candidate.phase)
			switch {
			case errors.Is(err, ErrWritesLocked), errors.Is(err, errcode.WORK003), errors.Is(err, errcode.WORK002),
				errors.Is(err, errcode.AGENT003), errors.Is(err, errcode.RES001):
				return nil
			default:
				return err
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (db *tenantTx) heldReceiptCandidates(ctx context.Context) ([]heldReceiptCandidate, error) {
	rows, err := db.raw.Query(ctx, `
SELECT parent.id,parent.trust_generation::bigint,s.step_no,r.attempt,r.work_digest::bytea,r.agent_id,r.target_id,r.phase
FROM operations parent JOIN operation_steps s ON (s.org_id,s.operation_id)=(parent.org_id,parent.id)
JOIN work_receipts r ON (r.org_id,r.operation_id,r.step_no)=(s.org_id,s.operation_id,s.step_no)
JOIN organizations org ON org.id=parent.org_id
JOIN installations installation ON installation.id=org.installation_id
WHERE parent.org_id=$1 AND installation.id=$2 AND parent.trust_generation=installation.trust_generation
  AND NOT (installation.issuance_locked OR installation.restore_locked OR installation.upgrade_failed_locked)
  AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.installation_id=installation.id AND recovery.stage<>'unlocked')
  AND parent.phase='Held' AND parent.reason='result-unknown' AND parent.finished_at IS NULL AND s.completed_at IS NULL
  AND (r.phase='Completed' OR (r.phase='Rejected' AND r.attempt=s.attempt))
  AND (`+confirmableHeldResult+`)
ORDER BY parent.id,s.step_no,r.phase LIMIT 32`, db.org(), postgresID(db.store.installation))
	if err != nil {
		return nil, databaseError("could not find held receipts to reconcile", err)
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (heldReceiptCandidate, error) {
		var result heldReceiptCandidate
		var digest []byte
		result.key.OrganizationID = db.org().Bytes
		err := row.Scan(&result.key.OperationID, &result.key.TrustGeneration, &result.key.Step,
			&result.binding.Attempt, &digest, &result.binding.Agent, &result.binding.Target, &result.phase)
		result.binding.WorkDigest = digestValue(digest)
		return result, err
	})
	return candidates, databaseError("could not read held receipts to reconcile", err)
}

// releaseUnacceptedRuntimeDeliveries confirms, after a hold, the session-bound
// deliveries that the node journal proved it never accepted. Such a delivery
// had no effect; when nothing else is unconfirmed the work leaves the hold
// without a human resolution and the next delivery round follows.
func (store *Store) releaseUnacceptedRuntimeDeliveries(ctx context.Context, org work.ID) error {
	var keys []ports.StepKey
	err := store.inWorkerTx(ctx, org, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		rows, err := tx.Query(ctx, `
SELECT o.id,o.trust_generation::bigint,s.step_no FROM operations o
JOIN operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
JOIN step_signing_intents i ON (i.org_id,i.operation_id,i.step_no,i.attempt,i.lease_fence)=(s.org_id,s.operation_id,s.step_no,s.attempt,s.lease_fence)
JOIN signed_envelopes e ON (e.org_id,e.operation_id,e.step_no,e.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
WHERE o.org_id=$1 AND o.phase='Held' AND o.reason='result-unknown' AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL
  AND s.completed_at IS NULL AND i.authorized_action='DeliverSecret' AND i.delivery_purpose IN ('runtime','registry-pull')
  AND (`+provedUnacceptedIntent+`)
ORDER BY o.id,s.step_no LIMIT 16`, postgresID(org))
		if err != nil {
			return databaseError("could not find unaccepted runtime deliveries", err)
		}
		keys, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ports.StepKey, error) {
			key := ports.StepKey{OrganizationID: org}
			err := row.Scan(&key.OperationID, &key.TrustGeneration, &key.Step)
			return key, err
		})
		return databaseError("could not read unaccepted runtime deliveries", err)
	})
	if err != nil {
		return err
	}
	for _, key := range keys {
		err := store.releaseUnacceptedRuntimeDelivery(ctx, key)
		switch {
		case errors.Is(err, ErrWritesLocked), errors.Is(err, errcode.WORK003), errors.Is(err, errcode.WORK002),
			errors.Is(err, errcode.AGENT003), errors.Is(err, errcode.RES001):
		case err != nil:
			return err
		}
	}
	return nil
}

func (store *Store) releaseUnacceptedRuntimeDelivery(ctx context.Context, key ports.StepKey) error {
	if !isDockerSecretDelivery(key.Step) {
		if _, delivery, pull := work.DockerPullStep(key.Step); !pull || !delivery {
			return nil
		}
	}
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.lockOperation(ctx, q, key); err != nil {
			return err
		}
		if err := settleSupersededRuntimeDelivery(ctx, tx, key, false); err != nil {
			return err
		}
		var confirmed bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM operations parent
WHERE (parent.org_id,parent.id)=($1,$2) AND parent.phase='Held' AND parent.reason='result-unknown' AND (`+confirmableHeldResult+`))`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))).Scan(&confirmed)
		if err != nil || !confirmed {
			return databaseError("could not confirm the held work", err)
		}
		return settleStep(ctx, q, key, sqlgen.OperationPhasePrepare, "")
	})
}
