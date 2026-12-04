package release

import (
	"context"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type PlanReader interface {
	ApprovalOrganizations(context.Context, work.ID, ports.Principal) ([]work.ID, error)
	ReleaseOperation(context.Context, ports.ID, ports.Principal, ports.OperationID) (ports.ReleaseOperation, error)
	ReleaseApprovals(context.Context, ports.ReleaseQuery) ([]ports.ReleaseApprovalRecord, error)
	PlanScope(context.Context, work.ID, ports.Principal, model.PlanID) (ports.TenantScope, error)
	PlanDisplay(context.Context, ports.TenantScope, model.ChangePlan) (ports.PlanPresentation, error)
}

type PlanOperations struct {
	Service      *plans.Service
	Reader       PlanReader
	Installation work.ID
}

func (s PlanOperations) PlanRelease(ctx context.Context, request plans.CreateRequest) (server.ChangePlan, error) {
	plan, err := s.Service.Create(ctx, request)
	if err != nil {
		return server.ChangePlan{}, err
	}
	return s.view(ctx, request.Scope, plan)
}

func (s PlanOperations) PlanResponse(ctx context.Context, request plans.CreateRequest) (server.PlanCreatedJSONResponse, error) {
	return planResponse(ctx, s, request)
}

func planResponse(ctx context.Context, planner Planner, request plans.CreateRequest) (server.PlanCreatedJSONResponse, error) {
	plan, err := planner.PlanRelease(ctx, request)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return CreatedPlan(plan), nil
}

func (s PlanOperations) Get(ctx context.Context, actor ports.Principal, req server.GetChangePlanRequestObject) (server.GetChangePlanResponseObject, error) {
	plan, scope, err := s.read(ctx, actor, model.PlanID(req.PlanId))
	if err != nil {
		return nil, err
	}
	body, err := s.view(ctx, scope, plan)
	return server.GetChangePlan200JSONResponse{Body: body, Headers: server.GetChangePlan200ResponseHeaders{
		ETag: new(plans.ETag(plan.Digest)),
	}}, err
}

// OriginalAction uses the same ownership, credential and scope checks as plan review.
func (s PlanOperations) OriginalAction(ctx context.Context, actor ports.Principal, id model.PlanID) (model.Action, error) {
	plan, _, err := s.read(ctx, actor, id)
	return plan.Action, err
}

func (s PlanOperations) read(ctx context.Context, actor ports.Principal, id model.PlanID) (model.ChangePlan, ports.TenantScope, error) {
	scope, err := s.Reader.PlanScope(ctx, s.Installation, actor, id)
	if err != nil {
		return model.ChangePlan{}, scope, err
	}
	plan, err := s.Service.Get(ctx, scope, ports.RequestIDFromContext(ctx), id)
	return plan, scope, err
}

func (s PlanOperations) Apply(ctx context.Context, actor ports.Principal, session ports.HumanSession,
	req server.ApplyChangePlanRequestObject) (server.ApplyChangePlanResponseObject, error) {
	id := model.PlanID(req.PlanId)
	scope, err := s.Reader.PlanScope(ctx, s.Installation, actor, id)
	if err != nil {
		return nil, err
	}
	request := plans.ApplyRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), PlanID: id,
		IfMatch: req.Params.IfMatch, IdempotencyKey: req.Params.IdempotencyKey, Session: session,
	}
	if req.Body.ApprovalRef != nil {
		request.ApprovalID = work.ID(*req.Body.ApprovalRef)
	}
	if req.Params.CodenameStepUp != nil {
		request.StepUp = secretvalue.New([]byte(*req.Params.CodenameStepUp))
		defer request.StepUp.Destroy()
	}
	if req.Params.CodenameConfirmation != nil {
		value := secretvalue.New([]byte(*req.Params.CodenameConfirmation))
		defer value.Destroy()
		request.Confirmation = &value
	}
	result, err := s.Service.Apply(ctx, request)
	if err != nil {
		return nil, err
	}
	op := result.Operation
	record, err := s.Reader.ReleaseOperation(ctx, s.Installation, actor, op.ID)
	if err != nil {
		return nil, errcode.New(errcode.PLATFORM002, err)
	}
	body, err := operationView(record)
	if err != nil {
		return nil, err
	}
	return server.ApplyChangePlan202JSONResponse{OperationAcceptedJSONResponse: server.OperationAcceptedJSONResponse{
		Body: body, Headers: server.OperationAcceptedResponseHeaders{Location: new("/api/v1/operations/" + work.ID(op.ID).String())},
	}}, nil
}

func (s PlanOperations) view(ctx context.Context, scope ports.TenantScope, plan model.ChangePlan) (server.ChangePlan, error) {
	display, err := s.Reader.PlanDisplay(ctx, scope, plan)
	if err != nil {
		return server.ChangePlan{}, err
	}
	var subjectName *string
	if plan.Risk == model.RiskDestructive {
		if display.SubjectName == "" {
			return server.ChangePlan{}, errcode.PLATFORM001
		}
		subjectName = &display.SubjectName
	}
	if plan.BaseGeneration > math.MaxInt {
		return server.ChangePlan{}, errcode.PLATFORM001
	}
	source := "change-plan"
	if plan.Action == "planAppDeploy" || plan.Action == "planReleaseRollback" || plan.Action == "planResolveHeldOperation" || plan.Action == "planAdoptOperationTransition" {
		source = "deployment-review"
	}
	if model.FleetPlan(plan.Action) {
		source = "fleet-review"
	}
	if plan.Action == "planBackupDestination" || plan.Action == "planBackupPolicySet" ||
		plan.Action == "planBackupCreate" || plan.Action == "planBackupVerify" {
		source = "backup-review"
	}
	diff := make([]server.PlanDifference, 0, len(display.Differences))
	for _, value := range display.Differences {
		blockSource := source
		if ports.IsSupplyPlan(plan.Action) {
			blockSource = value.Component
		}
		path := "/" + value.Component
		if value.Reference != (work.ID{}) {
			path += "/" + value.Reference.String()
		}
		diff = append(diff, server.PlanDifference{Path: path, Change: server.PlanDifferenceChange(value.Change),
			Before: reviewedValue(blockSource, value.Before), After: reviewedValue(blockSource, value.After)})
	}
	human := scope.Subject().Kind() == model.SubjectHuman
	approvals := planApprovalRequirements(plan, human)
	var ownership *server.RouteOwnershipChallenge
	if display.OwnershipHost != "" && display.OwnershipTXT.Value != "" {
		ownership = &server.RouteOwnershipChallenge{TxtName: "_codename-verify." + display.OwnershipHost,
			TxtValue: display.OwnershipTXT.Value, ExpiresAt: display.OwnershipTXT.ExpiresAt}
	}
	return server.ChangePlan{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "ChangePlan",
		Metadata: scopedMetadata(plan.Scope, work.ID(plan.ID), display.CreatedAt, strings.Trim(plans.ETag(plan.Digest), "\"")),
		Spec:     server.ChangePlanSpec{SubjectRef: server.SubjectRef{Uid: server.UID(display.Subject), Kind: server.SubjectRefKind(display.SubjectKind)}},
		Status: &server.ChangePlanStatus{
			Phase: server.ChangePlanStatusPhase(plan.Phase), Digest: "sha256:" + plan.Digest.String(),
			BaseGeneration: int(plan.BaseGeneration), ExpiresAt: plan.ExpiresAt, Conditions: planConditions(plan, display, human),
			Diff: diff, Impact: server.Impact(display.Impact), Irreversible: plan.Irreversible,
			OwnershipChallenge: ownership, SubjectName: subjectName, Risk: server.Risk(plan.Risk), RequiredApprovals: approvals, OperationRef: optionalID(work.ID(display.Operation)),
		},
	}, nil
}

func planConditions(plan model.ChangePlan, display ports.PlanPresentation, human bool) []server.Condition {
	if human && display.FreshMFA && (plan.Phase == model.PlanReady || plan.Phase == model.PlanAwaitingApproval) {
		return []server.Condition{{
			Type: "ApplyStepUpRequired", Status: "True", Reason: "ActionMFARequired", LastTransitionTime: display.CreatedAt,
		}}
	}
	if plan.Phase == model.PlanStale && display.StaleReason != "" {
		return []server.Condition{{
			Type: "Stale", Status: "True", Reason: display.StaleReason, LastTransitionTime: display.StaleAt,
		}}
	}
	return []server.Condition{}
}

func reviewedValue(source, value string) *server.UntrustedBlock {
	if value == "" {
		return nil
	}
	const textLimit = 65536
	truncated := len(value) > textLimit
	if truncated {
		end := textLimit
		for !utf8.RuneStart(value[end]) {
			end--
		}
		value = value[:end]
	}
	return &server.UntrustedBlock{Source: source, Text: value, Untrusted: true, Truncated: truncated}
}

func scopedMetadata(scope model.ScopeRef, id work.ID, created time.Time, version string) server.ScopedMetadata {
	return server.ScopedMetadata{Uid: server.UID(id), Name: id.String(),
		Org: optionalID(scope.OrganizationID), Project: optionalID(scope.ProjectID), Environment: optionalID(scope.EnvironmentID),
		Generation: 1, CreatedAt: created, UpdatedAt: created, ResourceVersion: version,
	}
}

func (s PlanOperations) PlanHeldResolution(ctx context.Context, actor ports.Principal,
	req server.PlanResolveHeldOperationRequestObject) (server.PlanResolveHeldOperationResponseObject, error) {
	id := model.OperationID(req.OperationId)
	operation, err := s.Reader.ReleaseOperation(ctx, s.Installation, actor, id)
	if err != nil {
		return nil, err
	}
	body, err := s.PlanRelease(ctx, plans.CreateRequest{
		Scope: operation.Scope, RequestID: ports.RequestIDFromContext(ctx), Action: "planResolveHeldOperation",
		Target: work.ID(id), Input: req.Body, IdempotencyKey: req.Params.IdempotencyKey,
	})
	return server.PlanResolveHeldOperation201JSONResponse{PlanCreatedJSONResponse: server.PlanCreatedJSONResponse{
		Body: body, Headers: server.PlanCreatedResponseHeaders{Location: new("/api/v1/change-plans/" + work.ID(body.Metadata.Uid).String())},
	}}, err
}

func (s PlanOperations) PlanTransitionAdoption(ctx context.Context, actor ports.Principal,
	req server.PlanAdoptOperationTransitionRequestObject) (server.PlanAdoptOperationTransitionResponseObject, error) {
	id := model.OperationID(req.OperationId)
	operation, err := s.Reader.ReleaseOperation(ctx, s.Installation, actor, id)
	if err != nil {
		return nil, err
	}
	response, err := s.PlanResponse(ctx, plans.CreateRequest{
		Scope: operation.Scope, RequestID: ports.RequestIDFromContext(ctx), Action: model.PlanTransitionAdoption,
		Target: work.ID(id), Input: req.Body, IdempotencyKey: req.Params.IdempotencyKey,
	})
	if err != nil {
		return nil, err
	}
	return server.PlanAdoptOperationTransition201JSONResponse{PlanCreatedJSONResponse: response}, nil
}

func planApprovalRequirements(plan model.ChangePlan, human bool) []server.ApprovalRequirement {
	approvals := []server.ApprovalRequirement{}
	if !human && plan.Phase == model.PlanAwaitingApproval {
		approvals = append(approvals, server.ApprovalRequirement{Count: 1, Kind: "person"})
	}
	if human && plan.Action == model.PlanTransitionAdoption && plan.Phase == model.PlanReady {
		approvals = append(approvals, server.ApprovalRequirement{Count: 1, Kind: "mfa"})
	}
	return approvals
}
