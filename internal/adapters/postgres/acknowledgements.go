package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

// HoldUnacknowledged blocks further effects after the receipt window closes.
func (store *Store) HoldUnacknowledged(ctx context.Context, org ports.ID) error {
	if err := store.inWorkerTx(ctx, org, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if err := store.holdUnacknowledged(ctx, q, org); err != nil {
			return err
		}
		return store.holdExpiredEdgeSteps(ctx, tx, q, org)
	}); err != nil {
		return err
	}
	return store.settleCancellations(ctx, org)
}

func (store *Store) holdUnacknowledged(ctx context.Context, q *sqlgen.Queries, org ports.ID) error {
	params := sqlgen.ExpiredAcknowledgementsParams{OrgID: postgresID(org)}
	candidates, err := q.ExpiredAcknowledgements(ctx, params)
	if err != nil {
		return databaseError("could not find unacknowledged steps", err)
	}
	if len(candidates) == 0 {
		return nil
	}
	install := postgresID(store.installation)
	if err := q.ShareTrustLock(ctx, install); err != nil {
		return databaseError("could not lock installation trust", err)
	}
	for _, candidate := range candidates {
		state, err := q.LockStepOperation(ctx, sqlgen.LockStepOperationParams{
			OrgID: params.OrgID, OperationID: candidate.ID, InstallationID: install, TrustGeneration: candidate.TrustGeneration,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return databaseError("could not lock unacknowledged operation", err)
		}
		if state.WritesLocked || state.TrustGeneration != candidate.TrustGeneration {
			continue
		}

		// Receipt processing uses the same operation lock. Re-read after locking
		// so a receipt that committed while we waited can prevent the hold.
		params.OperationID = candidate.ID
		stillDue, err := q.ExpiredAcknowledgements(ctx, params)
		if err != nil {
			return databaseError("could not recheck acknowledgement", err)
		}
		key := ports.StepKey{OrganizationID: org, OperationID: candidate.ID.Bytes}
		if err := holdExpiredAcknowledgement(ctx, q, key, stillDue); err != nil {
			return err
		}
	}
	return nil
}

func holdExpiredAcknowledgement(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, due []sqlgen.ExpiredAcknowledgementsRow) error {
	for _, step := range due {
		key.Step = work.StepNumber(unsignedStepNumber(step.StepNo))
		// Keep the parent runnable while dispatch acquires the approved successor.
		retry, err := appliedHeldRetry(ctx, q, key, step.Attempt, ports.Digest(step.WorkDigest))
		if err != nil {
			return err
		}
		if retry.Attempt == 0 {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown")
		}
	}
	return nil
}

func (store *Store) holdExpiredEdgeSteps(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, org ports.ID) error {
	rows, err := tx.Query(ctx, `SELECT o.id,o.trust_generation::bigint,s.step_no FROM operations o
		JOIN operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
		JOIN step_signing_intents p ON (p.org_id,p.operation_id,p.step_no,p.attempt,p.lease_fence)=(s.org_id,s.operation_id,s.step_no,s.attempt,s.lease_fence)
		WHERE o.org_id=$1 AND o.action IN ('planRouteSet','planRouteDelete') AND o.phase IN ('Queued','Prepare')
		  AND o.cancel_requested_at IS NULL AND s.completed_at IS NULL AND s.lease_expires_at<=clock_timestamp()
		  AND p.authorized_action='ApplyRoute' ORDER BY o.id LIMIT 16`, postgresID(org))
	if err != nil {
		return databaseError("could not read expired route attempts", err)
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ports.StepKey, error) {
		var key ports.StepKey
		key.OrganizationID = org
		err := row.Scan(&key.OperationID, &key.TrustGeneration, &key.Step)
		return key, err
	})
	if err != nil {
		return databaseError("could not read expired route attempts", err)
	}
	for _, key := range keys {
		step, err := store.lockStep(ctx, q, key)
		switch {
		case errors.Is(err, ErrAlreadyDone), errors.Is(err, errcode.WORK002), errors.Is(err, errcode.WORK003),
			errors.Is(err, errcode.AGENT003), errors.Is(err, ErrWritesLocked):
			continue
		case err != nil:
			return err
		case step.LeaseLive || !step.IntentExists:
			continue
		}
		if err := settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown"); err != nil {
			return err
		}
	}
	return nil
}
