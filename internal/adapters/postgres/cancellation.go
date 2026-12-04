package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (store *Store) CheckRunningOperation(ctx context.Context, key ports.StepKey) error {
	return store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		stopped, err := q.OperationCancellationRequested(ctx, sqlgen.OperationCancellationRequestedParams{
			OrgID: postgresID(key.OrganizationID), ID: postgresID(work.ID(key.OperationID)),
			InstallationID: postgresID(store.installation), TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration)),
		})
		if err == nil && stopped {
			return errcode.WORK003
		}
		return unknownOperation(err)
	})
}

func (store *Store) settleCancellations(ctx context.Context, org work.ID) error {
	orgID, installation := postgresID(org), postgresID(store.installation)
	var due []sqlgen.FindDueCancellationsRow
	if err := store.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		var err error
		due, err = q.FindDueCancellations(ctx, sqlgen.FindDueCancellationsParams{OrgID: orgID, InstallationID: installation})
		return lookupError(err)
	}); err != nil {
		return err
	}
	for _, candidate := range due {
		if err := store.inWorkerTx(ctx, org, func(raw pgx.Tx, q *sqlgen.Queries) error {
			if err := q.ShareTrustLock(ctx, installation); err != nil {
				return lookupError(err)
			}
			db := &tenantTx{store: store, raw: raw, queries: q}
			return db.settleCancellation(ctx, sqlgen.LockCancellationParams{
				OrgID: orgID, ID: candidate.ID, TrustGeneration: candidate.TrustGeneration, InstallationID: installation,
			})
		}); err != nil {
			return err
		}
	}
	return nil
}

func (db *tenantTx) settleCancellation(ctx context.Context, key sqlgen.LockCancellationParams) error {
	q := db.queries
	step := ports.StepKey{OrganizationID: key.OrgID.Bytes, OperationID: key.ID.Bytes,
		TrustGeneration: work.Generation(unsignedCounter(key.TrustGeneration))}
	rollout, err := db.lockOperationRollout(ctx, step, key.InstallationID.Bytes)
	if err != nil {
		return err
	}
	if _, err := q.LockCancellation(ctx, key); err != nil {
		return lookupError(err)
	}
	due, err := q.FindDueCancellations(ctx, sqlgen.FindDueCancellationsParams{OrgID: key.OrgID, ID: key.ID, InstallationID: key.InstallationID})
	if err != nil || len(due) == 0 {
		return lookupError(err)
	}
	evidence, err := q.CancellationEvidence(ctx, sqlgen.CancellationEvidenceParams{OrgID: key.OrgID, ID: key.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return lookupError(err)
	}
	phase, reason := sqlgen.OperationPhaseCancelled, pgtype.Text{}
	switch {
	case evidence.Unresolved:
		phase, reason = sqlgen.OperationPhaseHeld, pgtype.Text{String: "result-unknown", Valid: true}
	case evidence.Succeeded:
		phase = sqlgen.OperationPhaseSucceeded
	case evidence.Applied:
		phase = sqlgen.OperationPhasePartiallyApplied
	}
	if heldParentFinished(phase) && rollout != nil {
		if err := db.finishStoppedRollout(ctx, rollout.position, rollout.app, &rollout.state, step.OperationID, evidence.Applied); err != nil {
			return err
		}
	}
	if err := requireWrite(q.SettleCancellation(ctx, sqlgen.SettleCancellationParams{
		OrgID: key.OrgID, ID: key.ID, NextPhase: phase, Reason: reason,
	})); err != nil {
		return err
	}
	return lookupError(q.AuditCancellation(ctx, sqlgen.AuditCancellationParams{OrgID: key.OrgID, ID: key.ID}))
}

func (db *tenantTx) finishStoppedRollout(ctx context.Context, position sqlgen.ReadRolloutCheckpointParams, app work.ID,
	state *releases.State, operation ports.OperationID, applied bool) error {
	if state.Run.Status != releases.Pending && state.Run.Status != releases.EffectUnknown {
		return nil
	}
	if err := state.StopSettled(work.ID(operation), applied); err != nil {
		return err
	}
	payload, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if state.Run.Plan.Restart {
		return db.saveRolloutCheckpoint(ctx, position, payload)
	}
	return db.writeRollout(ctx, position, app, *state, payload)
}

func (tx *tenantTx) requestCancellation(ctx context.Context, id work.ID) error {
	org := tx.org()
	if err := hierarchyWrite(tx.queries.RequestHierarchyCancellation(ctx, sqlgen.RequestHierarchyCancellationParams{
		OrgID: org, ID: postgresID(id),
	})); err != nil {
		return err
	}
	if err := tx.queries.ScheduleDispatchOrg(ctx, org); err != nil {
		return lookupError(err)
	}
	return nil
}
