package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/cp/rest/release"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) planFleet(ctx context.Context, action model.Action, org, id server.UID,
	name, key string, body any) (server.PlanCreatedJSONResponse, error) {
	f := s.deps.Fleet
	scope, err := f.scope(ctx, org, server.UID{}, server.UID{})
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	target := work.ID(id)
	if target == (work.ID{}) {
		if name == "" {
			return server.PlanCreatedJSONResponse{}, errcode.REQ001
		}
		target, err = f.Subjects.FleetPlanSubject(ctx, scope, action, name)
		if err != nil {
			return server.PlanCreatedJSONResponse{}, err
		}
	}
	value, err := s.deps.PlanOperations.PlanRelease(ctx, plans.CreateRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action, Target: target, Input: body, IdempotencyKey: key,
	})
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return release.CreatedPlan(value), nil
}

func (s *strictServer) planServerAdd(ctx context.Context, req server.PlanServerAddRequestObject) (server.PlanServerAddResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanServerAdd, req.OrgId, server.UID{}, req.Body.Name, req.Params.IdempotencyKey, req.Body)
	return server.PlanServerAdd201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planServerEdit(ctx context.Context, req server.PlanServerEditRequestObject) (server.PlanServerEditResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanServerEdit, req.OrgId, req.ServerId, "", req.Params.IdempotencyKey, req.Body)
	return server.PlanServerEdit201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planServerRemove(ctx context.Context, req server.PlanServerRemoveRequestObject) (server.PlanServerRemoveResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanServerRemove, req.OrgId, req.ServerId, "", req.Params.IdempotencyKey, req.Body)
	return server.PlanServerRemove201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planClusterConnect(ctx context.Context, req server.PlanClusterConnectRequestObject) (server.PlanClusterConnectResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanClusterConnect, req.OrgId, server.UID{}, req.Body.Name, req.Params.IdempotencyKey, req.Body)
	return server.PlanClusterConnect201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planPlacementGroupSet(ctx context.Context, req server.PlanPlacementGroupSetRequestObject) (server.PlanPlacementGroupSetResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanPlacementGroupSet, req.OrgId, server.UID{}, req.Body.Name, req.Params.IdempotencyKey, req.Body)
	return server.PlanPlacementGroupSet201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planAgentRevoke(ctx context.Context, req server.PlanAgentRevokeRequestObject) (server.PlanAgentRevokeResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanAgentRevoke, req.OrgId, req.AgentId, "", req.Params.IdempotencyKey, req.Body)
	return server.PlanAgentRevoke201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planClusterRemove(ctx context.Context, req server.PlanClusterRemoveRequestObject) (server.PlanClusterRemoveResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanClusterRemove, req.OrgId, req.ClusterId, "", req.Params.IdempotencyKey, req.Body)
	return server.PlanClusterRemove201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planProviderAccountRevoke(ctx context.Context, req server.PlanProviderAccountRevokeRequestObject) (server.PlanProviderAccountRevokeResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanProviderAccountRevoke, req.OrgId, req.ProviderAccountId, "", req.Params.IdempotencyKey, req.Body)
	return server.PlanProviderAccountRevoke201JSONResponse{PlanCreatedJSONResponse: value}, err
}

func (s *strictServer) planUserAccountDelete(ctx context.Context, req server.PlanUserAccountDeleteRequestObject) (server.PlanUserAccountDeleteResponseObject, error) {
	value, err := s.planFleet(ctx, model.PlanUserAccountDelete, req.OrgId, req.UserId, "", req.Params.IdempotencyKey, req.Body)
	return server.PlanUserAccountDelete201JSONResponse{PlanCreatedJSONResponse: value}, err
}
