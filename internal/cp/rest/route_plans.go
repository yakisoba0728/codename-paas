package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (s *strictServer) planRouteSet(ctx context.Context, req server.PlanRouteSetRequestObject) (server.PlanRouteSetResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	if invalidRouteDeclaration(req.Body.Spec) != "" {
		return nil, errcode.REQ006
	}
	target, err := s.deps.Edge.ConfigurationTarget(ctx, scope, "planRouteSet", req.Body.Name)
	if err != nil {
		return nil, err
	}
	body, err := s.createConfigurationPlan(ctx, scope, "planRouteSet", target, req.Params.IdempotencyKey, req.Body)
	return server.PlanRouteSet201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) planRouteDelete(ctx context.Context, req server.PlanRouteDeleteRequestObject) (server.PlanRouteDeleteResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	body, err := s.createConfigurationPlan(ctx, scope, "planRouteDelete", work.ID(req.RouteId), req.Params.IdempotencyKey, req.Body)
	return server.PlanRouteDelete201JSONResponse{PlanCreatedJSONResponse: body}, err
}
