package postgres

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// IssueRestartOrdinal reserves the next reviewed ordinal in the acceptance transaction.
func (s *Store) IssueRestartOrdinal(ctx context.Context, transaction ports.TenantTx, app, placement work.ID, generation work.Generation, issued uint64) (uint64, error) {
	tx, _, err := s.restartTransaction(transaction, API)
	if err != nil {
		return 0, err
	}
	if _, err := tx.lockApplicationGeneration(ctx, app); err != nil {
		return 0, err
	}
	if err := tx.checkApplicationIdle(ctx, app, true); err != nil {
		return 0, err
	}
	return s.issueRestartOrdinal(ctx, transaction, app, placement, generation, issued)
}

func (s *Store) issueRestartOrdinal(ctx context.Context, transaction ports.TenantTx, app, placement work.ID,
	generation work.Generation, issued uint64) (uint64, error) {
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

var _ deploy.RestartRows = DeploymentStore{}

func (DeploymentStore) ResolveRestart(ctx context.Context, transaction ports.TenantTx, resource ports.ScopedResource,
	request deploy.RestartRequest) ([]deploy.RestartTarget, error) {
	tx, err := deployTx(transaction, resource.Scope)
	if err != nil {
		return nil, err
	}
	ref, app := resource.Scope, postgresID(resource.Resource.ID)
	row, err := tx.queries.LockDeployApplication(ctx, sqlgen.LockDeployApplicationParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ID: app,
	})
	if err != nil {
		return nil, lookupError(err)
	}
	if work.Generation(unsignedCounter(row.Generation)) != request.BaseGeneration {
		return nil, errcode.PLAN003
	}
	var placement pgtype.UUID
	if request.PlacementRef != nil {
		placement = postgresID(*request.PlacementRef)
	}
	targets, err := tx.queries.ReadRestartTargets(ctx, sqlgen.ReadRestartTargetsParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		ApplicationID: app, PlacementID: placement, ServiceName: request.Service,
	})
	if err != nil {
		return nil, databaseError("could not resolve serving restart targets", err)
	}
	result := make([]deploy.RestartTarget, 0, len(targets))
	tx.restartGenerations = make(map[work.ID]work.Generation, len(targets))
	for _, target := range targets {
		kind := work.RuntimeDocker
		if target.GRuntime == "kubernetes" {
			kind = work.RuntimeKubernetes
		}
		if target.DesiredReplicas < 0 || target.PGeneration <= 0 || target.PIssuedRestartOrdinal < 0 || target.StAppliedRestartOrdinal < 0 {
			return nil, errcode.PLATFORM001
		}
		result = append(result, deploy.RestartTarget{
			Placement: target.PlacementID.Bytes, Target: target.TargetID.Bytes, Revision: target.ServingRevisionID.Bytes,
			Service: target.ServiceName, Replicas: uint32(target.DesiredReplicas), Runtime: kind, Availability: target.Availability,
			IssuedOrdinal: uint64(target.PIssuedRestartOrdinal), AppliedOrdinal: uint64(target.StAppliedRestartOrdinal),
			FixedPort: target.FixedPort, SingleWriter: target.HasVolume, SupportsRestart: target.RestartCapable,
		})
		tx.restartGenerations[target.PlacementID.Bytes] = work.Generation(target.PGeneration)
	}
	tx.restartReview, err = deploy.AnalyzeRestart(request, result)
	if err != nil {
		return nil, err
	}
	if err := tx.checkRestartPull(ctx, resource.Resource.ID, tx.restartReview); err != nil {
		return nil, err
	}
	return result, nil
}

func (DeploymentStore) AcceptRestart(ctx context.Context, transaction ports.TenantTx, plan model.ChangePlan,
	resource ports.ScopedResource, review deploy.RestartReview) error {
	tx, err := deployTx(transaction, resource.Scope)
	if err != nil || len(review.Changes) == 0 || len(review.Changes) > 500 {
		return errcode.PLAN003
	}
	if err := tx.checkApplicationPlanIdle(ctx, resource.Resource.ID, plan.ID, true); err != nil {
		return err
	}
	issued := make(map[work.ID]uint64)
	for _, change := range review.Changes {
		if change.After <= change.Before || change.After > math.MaxInt64 {
			return errcode.RUN002
		}
		if previous, found := issued[change.Placement]; found {
			if previous != change.After {
				return errcode.PLAN003
			}
			continue
		}
		ordinal, err := tx.store.issueRestartOrdinal(ctx, transaction, resource.Resource.ID, change.Placement,
			tx.restartGenerations[change.Placement], change.After-1)
		if err != nil {
			return err
		}
		issued[change.Placement] = ordinal
	}
	var step int32
	for _, change := range review.Changes {
		_, err := tx.raw.Exec(ctx, `
INSERT INTO approved_restart_steps (org_id, plan_id, plan_digest, step_no, placement_id, target_id, revision_id,
    previous_ordinal, issued_ordinal, interrupts) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			tx.org(), postgresID(work.ID(plan.ID)), plan.Digest[:], step,
			postgresID(change.Placement), postgresID(change.Target), postgresID(change.Revision),
			signedStepGeneration(change.Before), signedStepGeneration(change.After), change.Interruption != "")
		if err != nil {
			return databaseError("could not record approved restart stage", err)
		}
		step++
	}
	op, err := tx.queries.ReadReleaseForOperation(ctx, sqlgen.ReadReleaseForOperationParams{OrgID: tx.org(), PlanID: postgresID(work.ID(plan.ID))})
	if err != nil {
		return rowError("could not load restart operation", err)
	}
	placements := make([]pgtype.UUID, 0, len(issued))
	for placement := range issued {
		placements = append(placements, postgresID(placement))
	}
	return tx.approveDockerRouteShift(ctx, postgresID(resource.Resource.ID), op.ID, placements)
}
