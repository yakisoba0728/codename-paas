package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type DeploymentHolds struct {
	CheckRetryAgent ports.HeldRetryAgentChecker
}

var _ deploy.HeldRows = DeploymentHolds{}

type deploymentHold struct {
	Parent       model.OperationID
	Step         work.StepNumber
	Reason       model.OperationReason `json:",omitempty"`
	Review       string                `json:",omitempty"`
	Evidence     work.Digest
	Approved     deploy.RatedStep
	Current      deploy.RatedStep
	Rollback     *heldRollback    `json:",omitempty"`
	Retry        heldRetryBinding `json:",omitzero"`
	ChangedShift work.ID          `json:",omitzero"`
}

func heldSource(operation model.OperationID) string {
	return "operations/" + work.ID(operation).String()
}

func (h DeploymentHolds) ResolveHeld(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, input deploy.ResolveRequest) (deploy.HeldSnapshot, error) {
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
	installation, err := db.queries.IdentityInstallation(ctx, postgresID(op.Scope.InstallationID))
	if err != nil {
		return deploy.HeldSnapshot{}, databaseError("could not check held resolution issuance", err)
	}
	if installation.HistoryRegressed || op.Status.Reason == model.ReasonCPHistoryRegressed {
		return deploy.HeldSnapshot{}, errcode.PLAN003
	}
	claimed, err := db.queries.HasAppliedHeldResolution(ctx, sqlgen.HasAppliedHeldResolutionParams{
		OrgID: db.org(), ParentID: postgresID(work.ID(op.ID)),
		ExcludePlan: postgresID(work.ID(plans.ReviewPlanForApply(ctx))),
	})
	if err != nil {
		return deploy.HeldSnapshot{}, databaseError("could not check accepted held resolution", err)
	}
	if claimed {
		return deploy.HeldSnapshot{}, errcode.PLAN005
	}
	if op.Status.Phase != model.OperationHeld {
		return deploy.HeldSnapshot{}, errcode.PLAN003
	}
	row, err := db.heldParent(ctx, op.ID)
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	hold, err := db.reviewHeldBoundary(ctx, row, op.Status.Reason, input.Resolution)
	if err != nil {
		if plans.ReviewPlanForApply(ctx) != (model.PlanID{}) && errors.Is(err, errcode.REQ006) {
			return deploy.HeldSnapshot{}, errcode.PLAN003
		}
		return deploy.HeldSnapshot{}, err
	}

	if err := h.checkRetryAgent(ctx, op.Scope, hold.Retry); err != nil {
		return deploy.HeldSnapshot{}, err
	}

	if input.Resolution == deploy.Rollback {
		rollback, err := db.reviewHeldRollback(ctx, hold)
		if err != nil {
			return deploy.HeldSnapshot{}, err
		}
		hold.Rollback = &rollback
	}
	db.stagedHeld = &hold
	return snapshotHeldReview(op, hold)
}

func (h DeploymentHolds) checkRetryAgent(ctx context.Context, scope model.ScopeRef, retry heldRetryBinding) error {
	if retry.Attempt == 0 {
		return nil
	}
	if h.CheckRetryAgent == nil {
		return errcode.AGENT002
	}
	allows, err := h.CheckRetryAgent(ctx, ports.HeldRetryAgentRequest{Scope: scope, Target: retry.Target, Agent: retry.Agent,
		Trust: work.Generation(unsignedCounter(retry.Trust)), Enrollment: work.Generation(unsignedCounter(retry.Enrollment)), Action: retry.Action})
	if err != nil || !allows {
		return errcode.New(errcode.AGENT002, err)
	}
	return nil
}

func snapshotHeldReview(op model.Operation, hold deploymentHold) (deploy.HeldSnapshot, error) {
	hold.Review = ""
	payload, err := json.Marshal(hold)
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	return deploy.HeldSnapshot{Operation: op, EffectEvidence: hold.Evidence, CurrentReview: sha256.Sum256(payload),
		Approved: hold.Approved, Current: hold.Current}, nil
}

func (db *tenantTx) heldParent(ctx context.Context, operation model.OperationID) (sqlgen.LoadScopedHeldDeploymentRow, error) {
	ref := db.session.scope.Ref()
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(operation)), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return row, lookupError(err)
	}
	if row.Action == string(deploy.ResolveHeldAction) {
		return row, errcode.RES001
	}
	return row, nil
}

func (db *tenantTx) reviewHeldBoundary(ctx context.Context, row sqlgen.LoadScopedHeldDeploymentRow,
	reason model.OperationReason, resolution deploy.Resolution) (deploymentHold, error) {
	op := model.OperationID(row.ID.Bytes)
	if reason != model.ReasonRiskEscalated && reason != model.ReasonResultUnknown &&
		reason != model.ReasonAIDisabled && reason != model.ReasonPrincipalRevoked && reason != model.ReasonPolicyChanged {
		return deploymentHold{}, errcode.PLAN003
	}
	if resolution == deploy.Rollback && !row.ReleaseID.Valid {
		return deploymentHold{}, errcode.WithDetail(errcode.REQ006, "릴리스가 없는 작업입니다. 건너뛰거나 가능한 경우 재시도하세요.")
	}
	if reason == model.ReasonResultUnknown {
		return db.reviewUnknownEffect(ctx, op, resolution)
	}
	effects, err := db.queries.HeldStepEffects(ctx, sqlgen.HeldStepEffectsParams{OrgID: db.org(), OperationID: row.ID})
	if err != nil {
		return deploymentHold{}, databaseError("could not verify held deployment effects", err)
	}
	if effects.Unconfirmed {
		return deploymentHold{}, errcode.WithDetail(errcode.REQ006, "보류 단계의 효과를 확인 중입니다. 대상 노드를 재연결하여 영수증을 기다리세요.")
	}
	if resolution == deploy.Retry {
		if err := retryableHeldReason(row, reason); err != nil {
			return deploymentHold{}, err
		}
	}
	if reason == model.ReasonRiskEscalated {
		hold, err := db.riskHold(ctx, row)
		if err == nil && resolution == deploy.Retry && hold.ChangedShift != (work.ID{}) {
			err = db.reviewChangedHeldShift(ctx, row, hold)
		}
		hold.Review = heldResolutionRequirements(resolution, reason)
		return hold, err
	}
	first := int32(1)
	if row.ReleaseID.Valid || row.Action == string(deploy.RestartAction) {
		first = 0
	}
	step, err := db.queries.HeldUnsignedBoundary(ctx, sqlgen.HeldUnsignedBoundaryParams{
		OrgID: db.org(), OperationID: row.ID, FirstStep: first,
	})
	if err != nil {
		return deploymentHold{}, databaseError("could not identify held step", err)
	}
	hold := deploymentHold{Parent: op, Step: work.StepNumber(unsignedStepNumber(step)), Reason: reason}
	payload, err := json.Marshal(hold)
	hold.Evidence, hold.Review = sha256.Sum256(payload), heldResolutionRequirements(resolution, reason)
	return hold, err
}

func heldResolutionRequirements(resolution deploy.Resolution, reason model.OperationReason) string {
	const evidence = "미결 서명 의도 없음. "
	switch resolution {
	case deploy.Skip:
		return evidence + "보류 단계와 남은 단계를 종결합니다. 별도 승인과 적용 MFA가 필요합니다."
	case deploy.Rollback:
		return evidence + "마지막 정상 리비전과 사용 가능한 시크릿을 확인했습니다. 별도 승인과 적용 MFA가 필요합니다."
	case deploy.Retry:
		switch reason {
		case model.ReasonAIDisabled:
			return evidence + "AI 쓰기 중지가 해제됐고 원 주체가 유효합니다. 적용 MFA가 필요합니다."
		case model.ReasonPrincipalRevoked:
			return evidence + "원 주체가 다시 유효합니다. 적용 MFA가 필요합니다."
		case model.ReasonRiskEscalated:
			return evidence + "다시 평가한 위험 등급의 인가와 적용 MFA가 필요합니다."
		case model.ReasonResultUnknown, model.ReasonPolicyChanged, model.ReasonCPHistoryRegressed:
		}
	}
	return evidence
}

func retryableHeldReason(row sqlgen.LoadScopedHeldDeploymentRow, reason model.OperationReason) error {
	switch {
	case reason == model.ReasonPolicyChanged:
		return errcode.WithDetail(errcode.REQ006, "정책이 변경됐습니다. 건너뛰거나 되돌린 뒤 현재 정책으로 새 계획을 만드세요.")
	case reason == model.ReasonAIDisabled && row.AiWriteDisabled:
		return errcode.WithDetail(errcode.REQ006, "조직의 AI 쓰기 중지를 해제한 뒤 재시도하세요.")
	case (row.PrincipalRevoked || row.RetryCredentialExpired) && (reason == model.ReasonAIDisabled || reason == model.ReasonPrincipalRevoked):
		return errcode.WithDetail(errcode.REQ006, "원 주체의 인가를 확인하세요. 다른 주체는 건너뛰거나 되돌린 뒤 새 계획을 만들어야 합니다.")
	default:
		return nil
	}
}

func (db *tenantTx) riskHold(ctx context.Context, row sqlgen.LoadScopedHeldDeploymentRow) (deploymentHold, error) {
	op := model.OperationID(row.ID.Bytes)
	payload, err := db.queries.ReadDeploymentHold(ctx, sqlgen.ReadDeploymentHoldParams{
		OrgID: db.org(), ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID, Source: heldSource(op),
	})
	if err != nil {
		return deploymentHold{}, lookupError(err)
	}
	var hold deploymentHold
	if json.Unmarshal(payload, &hold) != nil || hold.Parent != op || hold.Evidence == (work.Digest{}) {
		return deploymentHold{}, errcode.PLATFORM001
	}
	return hold, nil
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
	parent := work.ID(snapshot.Operation.ID)
	application, err := db.queries.ReadHeldParentApplication(ctx, sqlgen.ReadHeldParentApplicationParams{
		OrgID: db.org(), ID: postgresID(parent),
	})
	if err != nil {
		return lookupError(err)
	}
	if _, err := db.lockApplicationGeneration(ctx, application.Bytes); err != nil {
		return err
	}
	if _, err := lockHierarchyCancelTarget(ctx, db, parent); err != nil {
		return err
	}
	current, err := db.Get(ctx, snapshot.Operation.ID)
	if err != nil || current.Status != snapshot.Operation.Status {
		return errcode.New(errcode.PLAN003, err)
	}
	adopted, err := db.hasTransitionAdoption(ctx, parent)
	if err != nil {
		return err
	}
	if adopted {
		return errcode.RES002
	}
	if request.Resolution == deploy.Rollback {
		return db.acceptHeldRollback(ctx, plan, snapshot)
	}
	if err := db.checkApplicationPlanIdle(ctx, application.Bytes, plan.ID, false, parent); err != nil {
		return err
	}
	if request.Resolution == deploy.Retry && db.stagedHeld.ChangedShift != (work.ID{}) {
		return db.acceptChangedHeldShift(ctx, plan, application, *db.stagedHeld)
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
	if parent.Phase != sqlgen.OperationPhaseHeld {
		if hold.Rollback == nil || !heldParentFinished(parent.Phase) {
			return deploymentHold{}, errcode.PLAN003
		}
		claimed, err := db.heldResolutionClaim(ctx, hold.Parent)
		if err != nil || claimed != model.OperationID(row.ID.Bytes) {
			return deploymentHold{}, errcode.New(errcode.PLAN003, err)
		}
	}
	var input deploy.ResolveRequest
	if json.Unmarshal(row.TypedInput, &input) != nil {
		return deploymentHold{}, errcode.PLAN003
	}
	if heldParentFinished(parent.Phase) {
		return hold, nil
	}
	latest, err := db.reviewHeldBoundary(ctx, parent, model.OperationReason(parent.Reason.String), input.Resolution)
	reviewedEvidence := hold
	reviewedEvidence.Rollback, reviewedEvidence.Review = nil, ""
	latest.Review = ""
	if err != nil {
		return deploymentHold{}, errcode.New(errcode.PLAN003, err)
	}
	// The applied plan owns this incident. A recorded terminal receipt can
	// strengthen the evidence for an already applied stop before dispatch.
	if (input.Resolution == deploy.Skip || input.Resolution == deploy.Rollback) &&
		hold.reason() == model.ReasonResultUnknown && latest.reason() == hold.reason() {
		reviewedEvidence.Evidence = latest.Evidence
	}
	if latest != reviewedEvidence {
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
	payload, err := json.Marshal(struct {
		Operation    model.OperationID
		OperationRef work.ID
	}{Operation: operation, OperationRef: work.ID(operation)})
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
	return row.Action == string(deploy.ResolveHeldAction) && row.AppliedReview && row.ActorKind == "human" && !row.PrincipalRevoked &&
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
