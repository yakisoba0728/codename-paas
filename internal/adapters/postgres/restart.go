package postgres

import (
	"context"
	"errors"
	"math"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

// IssueRestartOrdinal reserves the next reviewed ordinal in the acceptance transaction.
func (s *Store) IssueRestartOrdinal(ctx context.Context, transaction ports.TenantTx, app, placement work.ID, generation work.Generation, issued uint64) (uint64, error) {
	tx, scope, err := s.restartTransaction(transaction, API)
	if err != nil {
		return 0, err
	}
	if app == (work.ID{}) || placement == (work.ID{}) || generation == 0 || generation > math.MaxInt64 || issued >= math.MaxInt64 {
		return 0, errcode.REQ006
	}
	ordinal, err := tx.queries.IssueRestartOrdinal(ctx, sqlgen.IssueRestartOrdinalParams{
		OrgID: tx.org(), ProjectID: postgresID(scope.ProjectID), EnvironmentID: postgresID(scope.EnvironmentID),
		ApplicationID: postgresID(app), PlacementID: postgresID(placement),
		Generation: signedStepGeneration(uint64(generation)), PreviousOrdinal: signedStepGeneration(issued),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errcode.PLAN003
	}
	return unsignedCounter(ordinal), databaseError("could not issue restart ordinal", err)
}

type RestartObservation struct {
	Application, Placement, Release, Target, Revision work.ID
	Generation                                        work.Generation
	Previous, Ordinal                                 uint64
	ObservedAt                                        time.Time
}

// RecordRestartOrdinal records the new instance only after successful, verified work.
func (s *Store) RecordRestartOrdinal(ctx context.Context, transaction ports.TenantTx, observed RestartObservation) error {
	tx, scope, err := s.restartTransaction(transaction, Worker)
	if err != nil {
		return err
	}
	if observed.Application == (work.ID{}) || observed.Placement == (work.ID{}) || observed.Release == (work.ID{}) ||
		observed.Target == (work.ID{}) || observed.Revision == (work.ID{}) || observed.Generation == 0 ||
		observed.Generation > math.MaxInt64 || observed.Ordinal <= observed.Previous || observed.Ordinal > math.MaxInt64 || observed.ObservedAt.IsZero() {
		return errcode.REQ006
	}
	return requireWrite(tx.queries.RecordRestartOrdinal(ctx, sqlgen.RecordRestartOrdinalParams{
		OrgID: tx.org(), ProjectID: postgresID(scope.ProjectID), EnvironmentID: postgresID(scope.EnvironmentID),
		ApplicationID: postgresID(observed.Application), PlacementID: postgresID(observed.Placement),
		ReleaseID: postgresID(observed.Release), TargetID: postgresID(observed.Target), RevisionID: postgresID(observed.Revision),
		Generation: signedStepGeneration(uint64(observed.Generation)), RestartOrdinal: signedStepGeneration(observed.Ordinal),
		PreviousOrdinal: signedStepGeneration(observed.Previous),
		ObservedAt:      timestamp(observed.ObservedAt),
	}))
}

func (s *Store) restartTransaction(transaction ports.TenantTx, role Role) (*tenantTx, model.ScopeRef, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != s || s.role != role || tx.session.scope.Kind() != work.ScopeEnvironment {
		return nil, model.ScopeRef{}, ErrTenantScope
	}
	return tx, tx.session.scope.Ref(), nil
}
