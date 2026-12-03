package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

// HoldUnacknowledged blocks further effects after the receipt window closes.
func (store *Store) HoldUnacknowledged(ctx context.Context, org ports.ID) error {
	if err := store.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		return store.holdUnacknowledged(ctx, q, org)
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
		if len(stillDue) != 0 {
			key := ports.StepKey{OrganizationID: org, OperationID: candidate.ID.Bytes}
			if err := settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown"); err != nil {
				return err
			}
		}
	}
	return nil
}
