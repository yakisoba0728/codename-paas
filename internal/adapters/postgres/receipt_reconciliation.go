package postgres

import (
	"context"
	"errors"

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
