package plans

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const applyAction = "applyChangePlan"

type ApplyRequest struct {
	Scope          model.TenantScope
	RequestID      model.RequestID
	PlanID         model.PlanID
	IfMatch        string
	IdempotencyKey string
	ApprovalID     work.ID
	Confirmation   *secretvalue.Value
	Session        ports.HumanSession
	StepUp         ports.StepUpToken
}

type ApplyResult struct {
	Plan      model.ChangePlan
	Operation model.Operation
	Replayed  bool
	denial    error
}

func ApplyIntent(plan model.ChangePlan, metadata Metadata, approval work.ID) (ports.ActionIntent, error) {
	var approvalRef string
	if approval != (work.ID{}) {
		approvalRef = approval.String()
	}
	digest, err := requestproof.ApplyDigest("sha256:"+plan.Digest.String(), approvalRef)
	// If-Match in the digest already binds the reviewed generations and fence.
	target := ports.ScopedResource{Scope: metadata.Resource.Scope, Resource: work.ResourceRef{ID: metadata.Resource.Resource.ID}}
	return ports.ActionIntent{Action: applyAction, Resource: target, Digest: digest}, err
}

func (s *Service) Apply(ctx context.Context, request ApplyRequest) (ApplyResult, error) {
	ctx, err := s.prepareApply(ctx, request)
	if err != nil {
		return ApplyResult{}, err
	}
	var result ApplyResult
	err = s.transact(ctx, request.Scope, request.RequestID, applyAction, func(ctx context.Context, tx ports.TenantTx, rows Rows) error {
		var err error
		result, err = s.apply(ctx, tx, rows, request)
		if err != nil {
			return err
		}
		if result.denial != nil {
			return s.markRejected(ctx, tx, result.denial)
		}
		return s.accepted(ctx, tx, applyAction, result.Operation.ID)
	})
	if err != nil {
		return ApplyResult{}, err
	}
	if result.denial != nil {
		return ApplyResult{}, result.denial
	}
	return result, nil
}

// RouteApplyPreparation snapshots the ownership proof inside a short tenant transaction.
type RouteApplyPreparation interface {
	PrepareRouteApply(context.Context, ports.TenantTx, model.ChangePlan, Metadata) (func(context.Context) context.Context, error)
}

type TransitionApplyPreparation interface {
	ConfirmTransitionApply(context.Context, ports.TransitionAdoptionConfirmation) error
}

func (s *Service) prepareApply(ctx context.Context, request ApplyRequest) (context.Context, error) {
	route, routeOK := s.registry.(RouteApplyPreparation)
	adoption, adoptionOK := s.registry.(TransitionApplyPreparation)
	if (!routeOK && !adoptionOK) || request.Scope.Kind() != work.ScopeEnvironment {
		return ctx, nil
	}
	var observe func(context.Context) context.Context
	var confirm ports.TransitionAdoptionConfirmation
	err := s.transact(ctx, request.Scope, request.RequestID, applyAction, func(ctx context.Context, tx ports.TenantTx, rows Rows) error {
		plan, err := tx.Plans().GetForApply(ctx, request.PlanID)
		if err != nil || !eligibleApplyPreparation(plan, routeOK, adoptionOK) {
			return nil
		}
		input, ready, err := s.reviewApplyPreparation(ctx, tx, rows, request)
		if !ready || err != nil {
			return err
		}
		if plan.Action == model.PlanTransitionAdoption {
			confirm = ports.TransitionAdoptionConfirmation{PlanID: plan.ID, Digest: plan.Digest}
			return nil
		}
		observe, err = route.PrepareRouteApply(ctx, tx, input.plan, input.meta)
		return err
	})
	if err != nil {
		return ctx, err
	}
	if confirm != (ports.TransitionAdoptionConfirmation{}) {
		return ctx, adoption.ConfirmTransitionApply(ctx, confirm)
	}
	if observe != nil {
		ctx = observe(ctx)
	}
	return ctx, nil
}

func eligibleApplyPreparation(plan model.ChangePlan, route, adoption bool) bool {
	if plan.Phase != model.PlanReady && plan.Phase != model.PlanAwaitingApproval {
		return false
	}
	return route && plan.Action == "planRouteSet" && plan.BaseGeneration == 0 ||
		adoption && plan.Action == model.PlanTransitionAdoption
}

func (s *Service) reviewApplyPreparation(ctx context.Context, tx ports.TenantTx, rows Rows, request ApplyRequest) (application, bool, error) {
	input, err := parseApply(s.key, request)
	if err == nil {
		err = s.loadApplication(ctx, tx, rows, &input)
	}
	if err != nil {
		return input, false, err
	}
	input.now = s.clock.Now()
	return input, input.checkCurrent() == nil, nil
}

type application struct {
	request     ApplyRequest
	plan        model.ChangePlan
	meta        Metadata
	boundary    Boundary
	requirement policy.Requirement
	ref         IdempotencyRef
	match       work.Digest
	hash        work.Digest
	now         time.Time
	stepUp      ports.StepUpReceipt
}

func (s *Service) apply(ctx context.Context, tx ports.TenantTx, rows Rows, request ApplyRequest) (ApplyResult, error) {
	input, err := parseApply(s.key, request)
	if err != nil {
		return ApplyResult{}, err
	}
	input.now = s.clock.Now()
	if err := rows.LockOrganizationForApply(ctx); err != nil {
		return ApplyResult{}, err
	}
	// Reserve the idempotency key before locking the plan so different plans cannot race on one key.
	record, err := rows.LockIdempotency(ctx, input.ref, input.now)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := s.loadApplication(ctx, tx, rows, &input); err != nil {
		return ApplyResult{}, err
	}
	input.now = s.clock.Now()
	if record.ExpiresAt.After(input.now) {
		return replay(ctx, tx, input, record)
	}
	if err := input.checkCurrent(); err != nil {
		return settleUnavailable(ctx, rows, input.plan, err)
	}
	if err := s.consumeEvidence(ctx, tx, rows, &input); err != nil {
		return ApplyResult{}, err
	}
	return s.acceptOperation(ctx, tx, rows, input)
}

func settleUnavailable(ctx context.Context, rows Rows, plan model.ChangePlan, denial error) (ApplyResult, error) {
	if plan.Phase != model.PlanReady && plan.Phase != model.PlanAwaitingApproval {
		return ApplyResult{}, denial
	}
	var phase model.PlanPhase
	switch {
	case errors.Is(denial, errcode.PLAN002):
		phase = model.PlanExpired
	case errors.Is(denial, errcode.PLAN003):
		phase = model.PlanStale
	default:
		return ApplyResult{}, denial
	}
	if err := rows.SetPhase(ctx, plan.ID, phase); err != nil {
		return ApplyResult{}, err
	}
	if err := rows.DeletePending(ctx, plan.ID); err != nil {
		return ApplyResult{}, err
	}
	return ApplyResult{denial: denial}, nil
}

func (s *Service) markRejected(ctx context.Context, tx ports.TenantTx, denial error) error {
	return s.audit.AppendInTx(ctx, tx, ports.AuditRecord{
		SubjectID: tx.Session().PrincipalID(), RequestID: tx.Session().TraceID(),
		Action: applyAction, Code: string(errcode.Of(denial)),
	})
}

func parseApply(secret work.Digest, request ApplyRequest) (application, error) {
	match, err := ParseIfMatch(request.IfMatch)
	if err != nil {
		return application{}, err
	}
	key, err := keyDigest(secret, request.IdempotencyKey)
	if err != nil {
		return application{}, err
	}
	if request.PlanID == (model.PlanID{}) ||
		(request.Confirmation != nil && request.ApprovalID != (work.ID{})) {
		return application{}, errcode.REQ006
	}
	hash, err := jsonDigest("apply-request", struct {
		PlanID       model.PlanID
		IfMatch      work.Digest
		ApprovalID   work.ID
		Confirmation bool
	}{request.PlanID, match, request.ApprovalID, request.Confirmation != nil})
	return application{
		request: request, match: match, hash: hash,
		ref: IdempotencyRef{
			Subject: request.Scope.Subject().ID(), Scope: request.Scope.Ref(), Action: applyAction, Key: key,
		},
	}, err
}

type applyReviewPlan struct{}

// ReviewPlanForApply identifies the plan whose current evidence is being reviewed.
func ReviewPlanForApply(ctx context.Context) model.PlanID {
	plan, _ := ctx.Value(applyReviewPlan{}).(model.PlanID)
	return plan
}

func (s *Service) loadApplication(ctx context.Context, tx ports.TenantTx, rows Rows, input *application) error {
	plan, metadata, err := readPlan(ctx, tx, rows, input.request.PlanID, input.ref.Scope)
	if err != nil {
		return err
	}
	if plan.Subject != input.ref.Subject || metadata.SubjectKind != input.request.Scope.Subject().Kind() {
		return errcode.RES001
	}
	if plan.Digest != input.match {
		return errcode.PLAN001
	}
	if plan.Phase == model.PlanApplied && EdgeConfiguration(plan.Action) {
		boundary, err := s.authorizeReviewedEdge(ctx, rows, input.request.Scope.Subject(), plan, metadata)
		input.plan, input.meta, input.boundary = plan, metadata, boundary
		return err
	}
	typedInput := metadata.Input
	if plan.Phase == model.PlanApplied && (ports.IsSupplyPlan(plan.Action) ||
		plan.Action == model.PlanAgentRevoke || model.CheckpointRevocationPlan(plan.Action) || plan.Action == model.PlanTransitionAdoption ||
		plan.Action == "planResolveHeldOperation" || model.FleetRemovalPlan(plan.Action)) {
		typedInput = nil
	}
	ctx = context.WithValue(ctx, applyReviewPlan{}, plan.ID)
	boundary, requirement, handlerOK, err := s.authorize(ctx, rows, input.request.Scope.Subject(), plan.Action, metadata.Resource, typedInput)
	if err != nil {
		if plan.Action == model.PlanTransitionAdoption && errors.Is(err, errcode.RUN002) {
			return errcode.PLAN003
		}
		return err
	}
	if !handlerOK || metadata.Credential != boundary.Access.Credential {
		return errcode.AUTH002
	}
	input.plan, input.meta, input.boundary, input.requirement = plan, metadata, boundary, requirement
	return nil
}

func readPlan(ctx context.Context, tx ports.TenantTx, rows Rows, id model.PlanID, scope model.ScopeRef) (model.ChangePlan, Metadata, error) {
	plan, err := tx.Plans().GetForApply(ctx, id)
	if err != nil {
		return model.ChangePlan{}, Metadata{}, err
	}
	if plan.ID != id || id == (model.PlanID{}) || plan.Scope != scope {
		return model.ChangePlan{}, Metadata{}, errcode.RES001
	}
	metadata, err := rows.Metadata(ctx, id)
	if err != nil {
		return model.ChangePlan{}, Metadata{}, err
	}
	digest, err := reviewDigest(plan, metadata)
	if err != nil {
		return model.ChangePlan{}, Metadata{}, err
	}
	if metadata.Resource.Scope != plan.Scope || plan.Digest != digest {
		return model.ChangePlan{}, Metadata{}, errcode.PLATFORM001
	}
	return plan, metadata, nil
}

func replay(ctx context.Context, tx ports.TenantTx, input application, record IdempotencyRecord) (ApplyResult, error) {
	if record.Digest != input.hash || record.PlanID != input.plan.ID {
		return ApplyResult{}, errcode.PLAN004
	}
	if input.meta.TrustGeneration != input.boundary.TrustGeneration {
		return ApplyResult{}, errcode.PLAN003
	}
	operation, err := tx.Operations().Get(ctx, record.OperationID)
	if err != nil {
		return ApplyResult{}, err
	}
	if operation.ID != record.OperationID || operation.ID == (model.OperationID{}) ||
		operation.PlanID != input.plan.ID || operation.Scope != input.ref.Scope {
		return ApplyResult{}, errcode.PLATFORM001
	}
	return ApplyResult{Plan: input.plan, Operation: operation, Replayed: true}, nil
}

func (a application) checkCurrent() error {
	switch a.plan.Phase {
	case model.PlanApplied:
		return errcode.PLAN005
	case model.PlanDenied:
		return errcode.PLAN007
	case model.PlanExpired:
		return errcode.PLAN002
	case model.PlanStale, model.PlanSuperseded:
		return errcode.PLAN003
	case model.PlanReady, model.PlanAwaitingApproval:
	case model.PlanPlanned:
		return errcode.APPROVAL001
	default:
		return errcode.APPROVAL001
	}
	if !a.plan.ExpiresAt.After(a.now) {
		return errcode.PLAN002
	}
	return checkBoundary(a.plan, a.meta, a.boundary)
}

func checkBoundary(plan model.ChangePlan, meta Metadata, live Boundary) error {
	count, err := countChanges(live.Changes)
	if err != nil {
		return err
	}
	if meta.PolicyGeneration != live.Policy.Generation || meta.TrustGeneration != live.TrustGeneration ||
		meta.Resource != live.Resource || plan.Risk != live.Policy.Risk ||
		meta.ChangeCount != count || (plan.Risk == model.RiskDestructive && meta.SubjectName != live.SubjectName) || meta.DiffDigest != live.DiffDigest || live.Irreversible != plan.Irreversible {
		return errcode.PLAN003
	}
	return nil
}

func (s *Service) consumeEvidence(ctx context.Context, tx ports.TenantTx, rows Rows, input *application) error {
	if input.meta.Credential == policy.AI {
		if err := rows.CheckActiveOperations(ctx, input.plan.Subject); err != nil {
			return err
		}
	}
	if input.plan.Irreversible && input.meta.Credential != policy.Human {
		evidence, ok := rows.(EvidencePolicy)
		if !ok || !evidence.AllowApprovedIrreversible(input.plan.Action) ||
			input.meta.Credential != policy.AI || input.requirement != policy.Approval {
			return errcode.AUTH002
		}
	}
	switch input.requirement {
	case policy.FreshMFA, policy.ApprovalWithFreshMFA:
		return s.consumeFreshApplyEvidence(ctx, tx, rows, input)
	case policy.Approval, policy.ApprovalOrConfirmation:
		if input.request.Confirmation != nil {
			if input.requirement != policy.ApprovalOrConfirmation {
				return errcode.APPROVAL002
			}
			return s.confirm(ctx, tx, input.plan, input.meta.PolicyGeneration, input.meta.ChangeCount, *input.request.Confirmation)
		}
		return consumeApproval(ctx, rows, input.plan, input.request.ApprovalID, s.clock)
	case policy.None:
		if input.request.Confirmation != nil || input.request.ApprovalID != (work.ID{}) {
			return errcode.REQ006
		}
		return nil
	default:
		return errcode.AUTH002
	}
}

func (s *Service) consumeFreshApplyEvidence(ctx context.Context, tx ports.TenantTx, rows Rows, input *application) error {
	if input.request.Confirmation != nil || (input.requirement == policy.FreshMFA && input.request.ApprovalID != (work.ID{})) {
		return errcode.APPROVAL002
	}
	intent, err := ApplyIntent(input.plan, input.meta, input.request.ApprovalID)
	if err != nil {
		return err
	}
	input.stepUp, err = s.stepUp.ConsumeInTx(ctx, tx, input.request.Session, intent, input.request.StepUp)
	if err != nil {
		return err
	}
	if input.plan.Action == model.PlanTransitionAdoption {
		recorder, ok := tx.(interface{ SetTransitionAdoptionMFA(ports.StepUpReceipt) })
		if !ok {
			return errcode.PLATFORM001
		}
		recorder.SetTransitionAdoptionMFA(input.stepUp)
	}
	if input.requirement == policy.FreshMFA {
		return nil
	}
	return consumeApproval(ctx, rows, input.plan, input.request.ApprovalID, s.clock)
}

// MCP omits approvalRef (D-046), so the plan's own approval is bound; a supplied ref must still name it.
// Expiry is read only once the approval row is locked, since the apply may have waited on plan and approval
// locks; the store compares it again with database time at the transition itself.
func consumeApproval(ctx context.Context, rows Rows, plan model.ChangePlan, id work.ID, clock interface{ Now() time.Time }) error {
	approval, err := rows.ApprovalForPlan(ctx, plan.ID)
	if err != nil {
		return err
	}
	if id == (work.ID{}) {
		id = approval.ID
	}
	now := clock.Now()
	if approval.ID != id || id == (work.ID{}) || approval.PlanID != plan.ID || approval.Digest != plan.Digest ||
		approval.Receipt.ChallengeID == (model.ChallengeID{}) || approval.Decider == (model.SubjectID{}) || approval.Denied ||
		approval.Consumed || !approval.ExpiresAt.After(now) || !plan.ExpiresAt.After(now) || plan.Phase != model.PlanReady {
		return errcode.APPROVAL001
	}
	return rows.ConsumeApproval(ctx, id, plan.ID)
}

type appliedRevocationKey struct{}

type AppliedRevocation struct {
	Operation model.OperationID
	MFA       model.ChallengeID
}

func AppliedRevocationFromContext(ctx context.Context) AppliedRevocation {
	value, _ := ctx.Value(appliedRevocationKey{}).(AppliedRevocation)
	return value
}

func (s *Service) acceptOperation(ctx context.Context, tx ports.TenantTx, rows Rows, input application) (ApplyResult, error) {
	handler, ok := s.registry.Lookup(input.plan.Action)
	if !ok || handler == nil {
		return ApplyResult{}, errcode.AUTH002
	}
	id, err := s.newID()
	if err != nil {
		return ApplyResult{}, err
	}
	tailnet := TailnetBinding(input.plan.Action, input.meta.Input)
	steps := s.dispatchSteps(tx, input, tailnet != (work.ID{}))
	op := model.Operation{
		ID: model.OperationID(id), Scope: input.plan.Scope, PlanID: input.plan.ID, Action: input.plan.Action,
		Status: model.PhaseChange{Phase: model.OperationQueued}, Generation: 1,
	}
	if steps == 0 {
		op.Status.Phase = model.OperationSucceeded
	}
	if err := s.writeOperation(ctx, tx, rows, input, op); err != nil {
		return ApplyResult{}, err
	}
	if model.CheckpointRevocationPlan(input.plan.Action) {
		ctx = context.WithValue(ctx, appliedRevocationKey{}, AppliedRevocation{Operation: op.ID, MFA: input.stepUp.ChallengeID})
	}
	if err := handler(context.WithValue(ctx, applyReviewPlan{}, input.plan.ID), tx, input.plan); err != nil {
		return ApplyResult{}, err
	}
	if tailnet != (work.ID{}) {
		prepare, ok := tx.(TailnetWorkPreparer)
		if !ok || input.meta.SubjectKind != model.SubjectHuman {
			return ApplyResult{}, errcode.AUTH002
		}
		if err := prepare.PrepareTailnetWork(ctx, op, input.meta.Resource.Resource.ID, tailnet); err != nil {
			return ApplyResult{}, err
		}
	}
	if err := s.enqueuePlanSteps(ctx, tx, op, input.meta.TrustGeneration, steps); err != nil {
		return ApplyResult{}, err
	}
	return ApplyResult{Plan: input.plan, Operation: op}, rows.PutIdempotency(ctx, input.ref, IdempotencyRecord{
		Digest: input.hash, PlanID: op.PlanID, OperationID: op.ID, ExpiresAt: input.now.Add(idempotencyTTL),
	})
}

func (s *Service) dispatchSteps(tx ports.TenantTx, input application, tailnet bool) work.StepNumber {
	action := input.plan.Action
	if EdgeConfiguration(action) || tailnet {
		return changePlanSteps(action, input.boundary.Changes, tailnet)
	}
	rule, _ := policy.Lookup(action)
	registry, ok := s.registry.(TransactionRegistry)
	if rule.CompletesOnApply || (ok && registry.CompletesInTransaction(tx, action)) {
		return 0
	}
	return 1
}

func (s *Service) enqueuePlanSteps(ctx context.Context, tx ports.TenantTx, op model.Operation, trust work.Generation, count work.StepNumber) error {
	for step := work.StepNumber(1); step <= count; step++ {
		outboxID, err := s.newID()
		if err != nil {
			return err
		}
		notice := ports.DispatchNotice{
			DispatchRef: ports.DispatchRef{OrganizationID: op.Scope.OrganizationID, OutboxID: outboxID},
			OperationID: op.ID, Step: step, TrustGeneration: trust,
		}
		if err := tx.Outbox().InsertNotice(ctx, notice); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) writeOperation(ctx context.Context, tx ports.TenantTx, rows Rows, input application, op model.Operation) error {
	evidence := model.ConsumeEvidence{PlanID: op.PlanID, PlanDigest: input.plan.Digest, OperationID: op.ID, PrincipalID: input.plan.Subject}
	// Postgres operation provenance refers to the plan, so write the operation before recording consumption.
	authorization := model.OperationAuthorization{
		Subject: input.request.Scope.Subject(), Action: op.Action, Scope: op.Scope,
		PolicyGeneration: input.meta.PolicyGeneration, PlanDigest: input.plan.Digest,
	}
	if err := tx.Operations().InsertAuthorized(ctx, model.AuthorizedOperation{Operation: op, Authorization: authorization}); err != nil {
		return err
	}
	if err := tx.Plans().Consume(ctx, evidence); err != nil {
		return err
	}
	if err := rows.DeletePending(ctx, op.PlanID); err != nil {
		return err
	}
	return rows.RecordAcceptance(ctx, op.ID)
}
