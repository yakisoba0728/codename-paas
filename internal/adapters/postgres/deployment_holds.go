package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type DeploymentHolds struct{}

var _ deploy.HeldRows = DeploymentHolds{}

type deploymentHold struct {
	Parent   model.OperationID
	Step     work.StepNumber
	Evidence work.Digest
	Approved deploy.RatedStep
	Current  deploy.RatedStep
}

func heldSource(operation model.OperationID) string {
	return "operations/" + work.ID(operation).String()
}

func (DeploymentHolds) ResolveHeld(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, input deploy.ResolveRequest) (deploy.HeldSnapshot, error) {
	db, err := deployTx(tx, resource.Scope)
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	if input.Resolution != deploy.Retry {
		return deploy.HeldSnapshot{}, errcode.RUN001
	}
	op, err := db.Get(ctx, model.OperationID(resource.Resource.ID))
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	if op.Status.Reason != model.ReasonRiskEscalated || op.Status.Phase != model.OperationHeld {
		return deploy.HeldSnapshot{}, errcode.PLAN003
	}
	ref := resource.Scope
	payload, err := db.queries.ReadDeploymentHold(ctx, sqlgen.ReadDeploymentHoldParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), Source: heldSource(op.ID),
	})
	if err != nil {
		return deploy.HeldSnapshot{}, lookupError(err)
	}
	var hold deploymentHold
	if json.Unmarshal(payload, &hold) != nil || hold.Parent != op.ID || hold.Evidence == (work.Digest{}) || hold.Step == 0 {
		return deploy.HeldSnapshot{}, errcode.PLATFORM001
	}
	db.stagedHeld = &hold
	return deploy.HeldSnapshot{Operation: op, EffectEvidence: hold.Evidence, CurrentReview: sha256.Sum256(payload),
		Approved: hold.Approved, Current: hold.Current}, nil
}

func (DeploymentHolds) AcceptResolution(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan,
	snapshot deploy.HeldSnapshot, request deploy.ResolveRequest) error {
	db, err := deployTx(tx, plan.Scope)
	if err != nil {
		return err
	}
	if request.Resolution != deploy.Retry || db.stagedHeld == nil || db.stagedHeld.Parent != snapshot.Operation.ID {
		return errcode.PLAN003
	}
	return nil
}

type DeploymentStepEvaluation func(context.Context, ports.TenantTx, deploy.RatedStep) (deploy.Step, deploy.Vector, deploy.Vector, error)

// CheckDeploymentEffect evaluates the effect under the same lease and scope that can record a hold.
func (store *Store) CheckDeploymentEffect(ctx context.Context, scope model.TenantScope, fence ports.LeaseFence,
	stage deploy.Stage, evaluate DeploymentStepEvaluation) (bool, error) {
	if store.role != Worker || scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		fence.Key.OrganizationID != scope.Ref().OrganizationID || evaluate == nil {
		return false, ErrTenantScope
	}
	if ports.RequestIDFromContext(ctx) == (ports.RequestID{}) {
		ctx = ports.WithRequestID(ctx, ports.RequestID(fence.Key.OperationID))
	}
	var allowed bool
	err := store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		check := deploymentCheck{stage: stage, evaluate: evaluate}
		var err error
		allowed, err = deploy.CheckStep(ctx, tx, deploy.StepRows(&check), fence)
		if err != nil || allowed || check.boundary.Operation.Status.Phase == model.OperationHeld {
			return err
		}
		return check.save(ctx, db, fence)
	})
	return allowed && err == nil, err
}

type deploymentCheck struct {
	stage    deploy.Stage
	evaluate DeploymentStepEvaluation
	boundary deploy.StepBoundary
}

func (c *deploymentCheck) LockStep(ctx context.Context, transaction ports.TenantTx, fence ports.LeaseFence) (deploy.StepBoundary, error) {
	db := transaction.(*tenantTx)
	ref := db.session.scope.Ref()
	row, err := db.lockLeasedDeployment(ctx, fence)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	if row.Action != string(deploy.Action) && row.Action != string(deploy.ScaleAction) {
		return deploy.StepBoundary{}, errcode.RES001
	}
	if row.AcceptedPolicy <= 0 || row.CurrentPolicy <= 0 {
		return deploy.StepBoundary{}, errcode.PLATFORM001
	}
	var reviews []storedDeployment
	if json.Unmarshal(row.SanitizedDiff, &reviews) != nil || len(reviews) != 1 {
		return deploy.StepBoundary{}, errcode.PLATFORM001
	}
	index := slices.IndexFunc(reviews[0].Review.Steps, func(step deploy.RatedStep) bool { return step.Stage == c.stage })
	if index < 0 {
		return deploy.StepBoundary{}, errcode.RUN002
	}
	acceptedPolicy := work.Generation(unsignedCounter(row.AcceptedPolicy))
	currentPolicy := work.Generation(unsignedCounter(row.CurrentPolicy))
	currentScale, err := db.liveScaleEffectCurrent(ctx, fence, row.Action, reviews[0].Intent)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	approved := reviews[0].Review.Steps[index]
	current, base, desired, err := c.evaluate(ctx, transaction, approved)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	c.boundary = deploy.StepBoundary{
		Operation: model.Operation{Scope: ref, ID: fence.Key.OperationID, PlanID: model.PlanID(row.PlanID.Bytes),
			Action: model.Action(row.Action), Generation: 1,
			Status: model.PhaseChange{Phase: model.OperationPhase(row.Phase), Reason: model.OperationReason(row.Reason.String)}},
		Approved: approved, Current: current, Base: base, Desired: desired,
		AcceptedPolicyGeneration: acceptedPolicy, CurrentPolicyGeneration: currentPolicy,
		AIDisabled: row.ActorKind == "ai" && row.AiWriteDisabled, PrincipalRevoked: row.PrincipalRevoked,
		ResultUnknown: !currentScale,
	}
	return c.boundary, nil
}

func (c *deploymentCheck) save(ctx context.Context, db *tenantTx, fence ports.LeaseFence) error {
	b := c.boundary
	hold := deploymentHold{Parent: b.Operation.ID, Step: fence.Key.Step, Evidence: fence.WorkDigest,
		Approved: b.Approved, Current: deploy.Reassess(b.Current, b.Base, b.Desired)}
	payload, err := json.Marshal(hold)
	if err != nil {
		return err
	}
	return databaseError("could not persist held deployment evidence", db.queries.AppendDeploymentHold(ctx, sqlgen.AppendDeploymentHoldParams{
		OrgID: db.org(), ProjectID: postgresID(b.Operation.Scope.ProjectID), EnvironmentID: postgresID(b.Operation.Scope.EnvironmentID),
		Source: heldSource(b.Operation.ID), Payload: payload,
	}))
}

func (db *tenantTx) lockLeasedDeployment(ctx context.Context, fence ports.LeaseFence) (sqlgen.LoadScopedHeldDeploymentRow, error) {
	step, err := db.store.lockStep(ctx, db.queries, fence.Key)
	if err != nil {
		return sqlgen.LoadScopedHeldDeploymentRow{}, err
	}
	if !sameLease(step, fence) || step.IntentExists {
		return sqlgen.LoadScopedHeldDeploymentRow{}, ErrFenceLost
	}
	ref := db.session.scope.Ref()
	row, err := db.queries.LoadScopedHeldDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(fence.Key.OperationID)), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	return row, lookupError(err)
}

func (store *Store) ApproveDeploymentRetry(ctx context.Context, scope model.TenantScope, fence ports.LeaseFence,
	stage deploy.Stage, evaluate DeploymentStepEvaluation) error {
	if store.role != Worker || scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		fence.Key.OrganizationID != scope.Ref().OrganizationID || evaluate == nil {
		return ErrTenantScope
	}
	return store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		db := transaction.(*tenantTx)
		row, err := db.lockLeasedDeployment(ctx, fence)
		if err != nil {
			return err
		}
		if row.Action != string(deploy.ResolveHeldAction) || !row.AppliedReview || row.PrincipalRevoked || row.AcceptedPolicy != row.CurrentPolicy {
			return errcode.PLAN003
		}
		hold, err := db.loadReviewedRetry(ctx, row, stage)
		if err != nil {
			return err
		}
		step, base, desired, err := evaluate(ctx, transaction, hold.Current)
		if err != nil {
			return err
		}
		if deploy.Reassess(step, base, desired) != hold.Current {
			return errcode.PLAN003
		}
		return db.claimReviewedRetry(ctx, hold, fence.Key.OperationID)
	})
}

func (db *tenantTx) loadReviewedRetry(ctx context.Context, row sqlgen.LoadScopedHeldDeploymentRow, stage deploy.Stage) (deploymentHold, error) {
	var reviewed []deploymentHold
	if json.Unmarshal(row.SanitizedDiff, &reviewed) != nil || len(reviewed) != 1 || reviewed[0].Current.Stage != stage ||
		reviewed[0].Parent != model.OperationID(row.SubjectID.Bytes) {
		return deploymentHold{}, errcode.PLAN003
	}
	hold := reviewed[0]
	ref := db.session.scope.Ref()
	if err := db.queries.LockReleaseApplication(ctx, ref.OrganizationID.String()+"/retry/"+work.ID(hold.Parent).String()); err != nil {
		return deploymentHold{}, err
	}
	parent, err := db.queries.LoadScopedHeldDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(hold.Parent)), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return deploymentHold{}, lookupError(err)
	}
	if parent.Phase != sqlgen.OperationPhaseHeld || parent.Reason.String != string(model.ReasonRiskEscalated) {
		return deploymentHold{}, errcode.PLAN003
	}
	payload, err := db.queries.ReadDeploymentHold(ctx, sqlgen.ReadDeploymentHoldParams{
		OrgID: db.org(), ProjectID: parent.ProjectID, EnvironmentID: parent.EnvironmentID, Source: heldSource(hold.Parent),
	})
	if err != nil {
		return deploymentHold{}, lookupError(err)
	}
	var latest deploymentHold
	if json.Unmarshal(payload, &latest) != nil || latest != hold {
		return deploymentHold{}, errcode.PLAN003
	}
	return hold, nil
}

func (db *tenantTx) claimReviewedRetry(ctx context.Context, hold deploymentHold, operation model.OperationID) error {
	ref := db.session.scope.Ref()
	params := sqlgen.ReadDeploymentRetryParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), Source: heldSource(hold.Parent),
	}
	payload, err := db.queries.ReadDeploymentRetry(ctx, params)
	if err == nil {
		var claim struct{ Operation model.OperationID }
		if json.Unmarshal(payload, &claim) != nil || claim.Operation != operation {
			return errcode.PLAN005
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	payload, err = json.Marshal(struct{ Operation model.OperationID }{operation})
	if err != nil {
		return err
	}
	return databaseError("could not claim approved deployment retry", db.queries.AppendDeploymentRetry(ctx, sqlgen.AppendDeploymentRetryParams{
		OrgID: params.OrgID, ProjectID: params.ProjectID, EnvironmentID: params.EnvironmentID, Source: params.Source, Payload: payload,
	}))
}
