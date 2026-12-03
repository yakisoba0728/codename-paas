package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) planHierarchy(ctx context.Context, action model.Action, ref model.ScopeRef, target work.ID,
	key string, input any) (server.PlanCreatedJSONResponse, error) {
	if s.deps.PlanOperations == nil {
		return server.PlanCreatedJSONResponse{}, errcode.PLATFORM001
	}
	scope, err := tenantScope(Principal(ctx), ref)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return s.deps.PlanOperations.PlanResponse(ctx, plans.CreateRequest{Scope: scope, Action: action, Target: target,
		RequestID: ports.RequestIDFromContext(ctx), IdempotencyKey: key, Input: input})
}

func (s *strictServer) planProjectCreate(ctx context.Context, req server.PlanProjectCreateRequestObject) (server.PlanProjectCreateResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, server.UID{}, server.UID{})
	plan, err := s.planHierarchy(ctx, "planProjectCreate", ref, ref.OrganizationID, req.Params.IdempotencyKey, req.Body)
	return server.PlanProjectCreate201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planEnvironmentCreate(ctx context.Context, req server.PlanEnvironmentCreateRequestObject) (server.PlanEnvironmentCreateResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, server.UID{})
	plan, err := s.planHierarchy(ctx, "planEnvironmentCreate", ref, ref.ProjectID, req.Params.IdempotencyKey, req.Body)
	return server.PlanEnvironmentCreate201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planEnvironmentAIPolicy(ctx context.Context, req server.PlanEnvironmentAIPolicyRequestObject) (server.PlanEnvironmentAIPolicyResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, req.EnvironmentId)
	plan, err := s.planHierarchy(ctx, "planEnvironmentAIPolicy", ref, ref.EnvironmentID, req.Params.IdempotencyKey, req.Body)
	return server.PlanEnvironmentAIPolicy201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planAppDelete(ctx context.Context, req server.PlanAppDeleteRequestObject) (server.PlanAppDeleteResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, req.EnvironmentId)
	plan, err := s.planHierarchy(ctx, "planAppDelete", ref, work.ID(req.AppId), req.Params.IdempotencyKey, req.Body)
	return server.PlanAppDelete201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planAppScale(ctx context.Context, req server.PlanAppScaleRequestObject) (server.PlanAppScaleResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, req.EnvironmentId)
	plan, err := s.planHierarchy(ctx, "planAppScale", ref, work.ID(req.AppId), req.Params.IdempotencyKey, req.Body)
	return server.PlanAppScale201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planOperationCancel(ctx context.Context, req server.PlanOperationCancelRequestObject) (server.PlanOperationCancelResponseObject, error) {
	if s.deps.ReadOperation == nil {
		return nil, errcode.PLATFORM001
	}
	id := work.ID(req.OperationId)
	credential := hierarchyCredential(ctx)
	view, err := s.deps.ReadOperation(ctx, credential.Principal, credential.Scope, credential.Application, id)
	if err != nil {
		return nil, err
	}
	plan, err := s.planHierarchy(ctx, "planOperationCancel", view.Operation.Scope, id, req.Params.IdempotencyKey, req.Body)
	return server.PlanOperationCancel201JSONResponse{PlanCreatedJSONResponse: plan}, err
}
