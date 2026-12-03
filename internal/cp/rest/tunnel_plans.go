package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (s *strictServer) planTunnelConnect(ctx context.Context, req server.PlanTunnelConnectRequestObject) (server.PlanTunnelConnectResponseObject, error) {
	body, err := s.configurationPlan(ctx, req.OrgId, "planTunnelConnect", req.Body.Name, req.Params.IdempotencyKey, req.Body)
	return server.PlanTunnelConnect201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) planTunnelRotate(ctx context.Context, req server.PlanTunnelRotateRequestObject) (server.PlanTunnelRotateResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	body, err := s.createConfigurationPlan(ctx, scope, "planTunnelRotate", work.ID(req.TunnelId), req.Params.IdempotencyKey, req.Body)
	return server.PlanTunnelRotate201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) planTunnelDelete(ctx context.Context, req server.PlanTunnelDeleteRequestObject) (server.PlanTunnelDeleteResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	body, err := s.createConfigurationPlan(ctx, scope, "planTunnelDelete", work.ID(req.TunnelId), req.Params.IdempotencyKey, req.Body)
	return server.PlanTunnelDelete201JSONResponse{PlanCreatedJSONResponse: body}, err
}
