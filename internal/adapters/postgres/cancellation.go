package postgres

import (
	"context"
	"errors"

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
		if err := store.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
			if err := q.ShareTrustLock(ctx, installation); err != nil {
				return lookupError(err)
			}
			return settleCancellation(ctx, q, sqlgen.LockCancellationParams{
				OrgID: orgID, ID: candidate.ID, TrustGeneration: candidate.TrustGeneration, InstallationID: installation,
			})
		}); err != nil {
			return err
		}
	}
	return nil
}

func settleCancellation(ctx context.Context, q *sqlgen.Queries, key sqlgen.LockCancellationParams) error {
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
	phase, reason := sqlgen.OperationPhaseCancelled, evidence.Reason
	switch {
	case evidence.Succeeded:
		phase, reason = sqlgen.OperationPhaseSucceeded, ""
	case evidence.Started:
		// A completed step only proves its own effect. It cannot establish that
		// a rollback or cleanup of the whole operation is safe.
		phase, reason = sqlgen.OperationPhaseHeld, "result-unknown"
	}
	if err := requireWrite(q.SettleCancellation(ctx, sqlgen.SettleCancellationParams{
		OrgID: key.OrgID, ID: key.ID, NextPhase: phase, Reason: pgtype.Text{String: reason, Valid: reason != ""},
	})); err != nil {
		return err
	}
	return lookupError(q.AuditCancellation(ctx, sqlgen.AuditCancellationParams{OrgID: key.OrgID, ID: key.ID}))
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
