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
	"github.com/jackc/pgx/v5/pgtype"
)

type DeploymentHolds struct{}

var _ deploy.HeldRows = DeploymentHolds{}

type deploymentHold struct {
	Parent   model.OperationID
	Step     work.StepNumber
	Evidence work.Digest
	Approved deploy.RatedStep
	Current  deploy.RatedStep
	Rollback *heldRollback `json:",omitempty"`
}

func heldSource(operation model.OperationID) string {
	return "operations/" + work.ID(operation).String()
}

func (DeploymentHolds) ResolveHeld(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, input deploy.ResolveRequest) (deploy.HeldSnapshot, error) {
	db, err := deployTx(tx, resource.Scope)
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	op, err := db.Get(ctx, model.OperationID(resource.Resource.ID))
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	adopted, err := db.hasTransitionAdoption(ctx, work.ID(op.ID))
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	if adopted {
		return deploy.HeldSnapshot{}, errcode.RES002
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
	if input.Resolution == deploy.Rollback {
		rollback, err := db.reviewHeldRollback(ctx, hold)
		if err != nil {
			return deploy.HeldSnapshot{}, err
		}
		hold.Rollback = &rollback
		payload, err = json.Marshal(hold)
		if err != nil {
			return deploy.HeldSnapshot{}, err
		}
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
	if db.stagedHeld == nil || db.stagedHeld.Parent != snapshot.Operation.ID {
		return errcode.PLAN003
	}
	if request.Resolution == deploy.Rollback {
		return db.acceptHeldRollback(ctx, plan, snapshot)
	}
	parent := work.ID(snapshot.Operation.ID)
	var subject pgtype.UUID
	var kind string
	if err := db.raw.QueryRow(ctx, `SELECT subject_id,subject_kind FROM operations WHERE org_id=$1 AND id=$2`,
		db.org(), postgresID(parent)).Scan(&subject, &kind); err != nil {
		return rowError("could not load held operation subject", err)
	}
	if kind != "Application" {
		return nil
	}
	return db.checkApplicationPlanIdle(ctx, subject.Bytes, plan.ID, false, parent)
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
		if err != nil || check.boundary.Operation.Status.Phase == model.OperationHeld {
			return err
		}
		if allowed {
			if check.rollback != nil {
				return db.finishHeldParent(ctx, *check.rollback, fence.Key, deploy.Rollback)
			}
			return nil
		}
		return check.save(ctx, db, fence)
	})
	return allowed && err == nil, err
}

type deploymentCheck struct {
	stage    deploy.Stage
	evaluate DeploymentStepEvaluation
	boundary deploy.StepBoundary
	rollback *deploymentHold
}

func (c *deploymentCheck) LockStep(ctx context.Context, transaction ports.TenantTx, fence ports.LeaseFence) (deploy.StepBoundary, error) {
	db := transaction.(*tenantTx)
	ref := db.session.scope.Ref()
	row, err := db.lockLeasedDeployment(ctx, fence)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	stored, err := c.reviewForStep(ctx, db, row, fence.Key.Step)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	if row.AcceptedPolicy <= 0 || row.CurrentPolicy <= 0 {
		return deploy.StepBoundary{}, errcode.PLATFORM001
	}
	index := slices.IndexFunc(stored.Review.Steps, func(step deploy.RatedStep) bool { return step.Stage == c.stage })
	if index < 0 {
		return deploy.StepBoundary{}, errcode.RUN002
	}
	acceptedPolicy := work.Generation(unsignedCounter(row.AcceptedPolicy))
	currentPolicy := work.Generation(unsignedCounter(row.CurrentPolicy))
	currentScale, err := db.liveScaleEffectCurrent(ctx, fence, row.Action, stored.Intent)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	approved := stored.Review.Steps[index]
	current, base, desired, err := c.evaluate(ctx, transaction, approved)
	if err != nil {
		return deploy.StepBoundary{}, err
	}
	action := model.Action(row.Action)
	if c.rollback != nil {
		action = deploy.Action
	}
	c.boundary = deploy.StepBoundary{
		Operation: model.Operation{Scope: ref, ID: fence.Key.OperationID, PlanID: model.PlanID(row.PlanID.Bytes),
			Action: action, Generation: 1,
			Status: model.PhaseChange{Phase: model.OperationPhase(row.Phase), Reason: model.OperationReason(row.Reason.String)}},
		Approved: approved, Current: current, Base: base, Desired: desired,
		AcceptedPolicyGeneration: acceptedPolicy, CurrentPolicyGeneration: currentPolicy,
		AIDisabled: row.ActorKind == "ai" && row.AiWriteDisabled, PrincipalRevoked: row.PrincipalRevoked,
		ResultUnknown: !currentScale,
	}
	return c.boundary, nil
}

func (c *deploymentCheck) reviewForStep(ctx context.Context, db *tenantTx, row sqlgen.LoadScopedHeldDeploymentRow, step work.StepNumber) (storedDeployment, error) {
	var err error
	var stored storedDeployment
	switch {
	case row.Action == string(deploy.RestartAction) && row.AppliedReview && c.stage == deploy.Restart:
		stored, err = storedRestartDeployment(row.SanitizedDiff, step)
	case row.ReleaseID.Valid && (row.Action == string(deploy.Action) || row.Action == string(deploy.ScaleAction)):
		var reviews []storedDeployment
		if json.Unmarshal(row.SanitizedDiff, &reviews) != nil || len(reviews) != 1 {
			return storedDeployment{}, errcode.PLATFORM001
		}
		stored = reviews[0]
	case approvedHeldResolution(row, deploy.Rollback) && row.ReleaseID.Valid:
		hold, err := db.loadReviewedHold(ctx, row)
		if err != nil {
			return storedDeployment{}, err
		}
		if hold.Rollback == nil {
			return storedDeployment{}, errcode.PLAN003
		}
		stored, c.rollback = hold.Rollback.Deployment, &hold
	default:
		return storedDeployment{}, errcode.RES001
	}
	return stored, err
}

func storedRestartDeployment(diff []byte, step work.StepNumber) (storedDeployment, error) {
	var reviews []deploy.RestartReview
	if json.Unmarshal(diff, &reviews) != nil || len(reviews) != 1 {
		return storedDeployment{}, errcode.PLATFORM001
	}
	approved, err := reviews[0].Step(step)
	return storedDeployment{Review: deploy.Review{Steps: []deploy.RatedStep{approved}}}, err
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
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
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
		if !approvedHeldResolution(row, deploy.Retry) {
			return errcode.PLAN003
		}
		hold, err := db.loadReviewedHold(ctx, row)
		if err != nil {
			return err
		}
		if hold.Current.Stage != stage {
			return errcode.PLAN003
		}
		step, base, desired, err := evaluate(ctx, transaction, hold.Current)
		if err != nil {
			return err
		}
		if deploy.Reassess(step, base, desired) != hold.Current {
			return errcode.PLAN003
		}
		return db.claimHeldResolution(ctx, hold, fence.Key.OperationID)
	})
}

func (db *tenantTx) loadReviewedHold(ctx context.Context, row sqlgen.LoadScopedHeldDeploymentRow) (deploymentHold, error) {
	var reviewed []deploymentHold
	if json.Unmarshal(row.SanitizedDiff, &reviewed) != nil || len(reviewed) != 1 ||
		reviewed[0].Parent != model.OperationID(row.SubjectID.Bytes) {
		return deploymentHold{}, errcode.PLAN003
	}
	hold := reviewed[0]
	ref := db.session.scope.Ref()
	if err := db.queries.LockReleaseApplication(ctx, ref.OrganizationID.String()+"/retry/"+work.ID(hold.Parent).String()); err != nil {
		return deploymentHold{}, err
	}
	parent, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(hold.Parent)), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return deploymentHold{}, lookupError(err)
	}
	if parent.Phase != sqlgen.OperationPhaseHeld || parent.Reason.String != string(model.ReasonRiskEscalated) {
		if hold.Rollback == nil || !heldParentFinished(parent.Phase) {
			return deploymentHold{}, errcode.PLAN003
		}
		claimed, err := db.heldResolutionClaim(ctx, hold.Parent)
		if err != nil || claimed != model.OperationID(row.ID.Bytes) {
			return deploymentHold{}, errcode.New(errcode.PLAN003, err)
		}
	}
	payload, err := db.queries.ReadDeploymentHold(ctx, sqlgen.ReadDeploymentHoldParams{
		OrgID: db.org(), ProjectID: parent.ProjectID, EnvironmentID: parent.EnvironmentID, Source: heldSource(hold.Parent),
	})
	if err != nil {
		return deploymentHold{}, lookupError(err)
	}
	var latest deploymentHold
	reviewedEvidence := hold
	reviewedEvidence.Rollback = nil
	if json.Unmarshal(payload, &latest) != nil || latest != reviewedEvidence {
		return deploymentHold{}, errcode.PLAN003
	}
	return hold, nil
}

func (db *tenantTx) heldResolutionClaim(ctx context.Context, parent model.OperationID) (model.OperationID, error) {
	ref := db.session.scope.Ref()
	payload, err := db.queries.ReadDeploymentRetry(ctx, sqlgen.ReadDeploymentRetryParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), Source: heldSource(parent),
	})
	if err != nil {
		return model.OperationID{}, err
	}
	var claim struct{ Operation model.OperationID }
	if json.Unmarshal(payload, &claim) != nil || claim.Operation == (model.OperationID{}) {
		return model.OperationID{}, errcode.PLATFORM001
	}
	return claim.Operation, nil
}

func (db *tenantTx) claimHeldResolution(ctx context.Context, hold deploymentHold, operation model.OperationID) error {
	claimed, err := db.heldResolutionClaim(ctx, hold.Parent)
	switch {
	case err == nil && claimed == operation:
		return nil
	case err == nil:
		return errcode.PLAN005
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	payload, err := json.Marshal(struct{ Operation model.OperationID }{operation})
	if err != nil {
		return err
	}
	ref := db.session.scope.Ref()
	return databaseError("could not claim approved deployment resolution", db.queries.AppendDeploymentRetry(ctx, sqlgen.AppendDeploymentRetryParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		Source: heldSource(hold.Parent), Payload: payload,
	}))
}

func approvedHeldResolution(row sqlgen.LoadScopedHeldDeploymentRow, resolution deploy.Resolution) bool {
	var input deploy.ResolveRequest
	return row.Action == string(deploy.ResolveHeldAction) && row.AppliedReview && !row.PrincipalRevoked &&
		row.AcceptedPolicy > 0 && row.AcceptedPolicy == row.CurrentPolicy &&
		(resolution == deploy.Retry || row.ApprovalConsumed) &&
		json.Unmarshal(row.TypedInput, &input) == nil && input.Resolution == resolution
}

func (db *tenantTx) loadScopedDeployment(ctx context.Context, args sqlgen.LoadScopedHeldDeploymentParams) (sqlgen.LoadScopedHeldDeploymentRow, error) {
	principal, err := db.queries.ReadDeploymentPrincipal(ctx, sqlgen.ReadDeploymentPrincipalParams{
		OrgID: args.OrgID, ID: args.ID, ProjectID: args.ProjectID, EnvironmentID: args.EnvironmentID,
	})
	if err != nil {
		return sqlgen.LoadScopedHeldDeploymentRow{}, err
	}
	if !principal.Valid {
		return db.queries.LoadScopedHeldDeployment(ctx, args)
	}
	if err := db.queries.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: args.OrgID, SubjectID: principal}); err != nil {
		return sqlgen.LoadScopedHeldDeploymentRow{}, err
	}
	row, err := db.queries.LoadScopedHeldDeployment(ctx, args)
	if err != nil {
		return row, err
	}
	binding := sqlgen.SetTenantScopeParams{OrgID: args.OrgID, SubjectID: postgresID(work.ID(db.session.PrincipalID()))}
	return row, db.queries.SetTenantScope(ctx, binding)
}
