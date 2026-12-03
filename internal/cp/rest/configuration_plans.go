package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (s *strictServer) configurationPlan(ctx context.Context, org server.UID, action model.Action, name, key string,
	input any) (server.PlanCreatedJSONResponse, error) {
	scope, err := s.edgeScope(ctx, org, server.UID{}, server.UID{})
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	target, err := s.deps.Edge.ConfigurationTarget(ctx, scope, action, name)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return s.createConfigurationPlan(ctx, scope, action, target, key, input)
}

func (s *strictServer) planNotificationSet(ctx context.Context, req server.PlanNotificationSetRequestObject) (server.PlanNotificationSetResponseObject, error) {
	body, err := s.configurationPlan(ctx, req.OrgId, "planNotificationSet", req.Body.Name, req.Params.IdempotencyKey, req.Body)
	return server.PlanNotificationSet201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) planProviderAccountConnect(ctx context.Context, req server.PlanProviderAccountConnectRequestObject) (server.PlanProviderAccountConnectResponseObject, error) {
	body, err := s.configurationPlan(ctx, req.OrgId, "planProviderAccountConnect", req.Body.Name, req.Params.IdempotencyKey, req.Body)
	return server.PlanProviderAccountConnect201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) planNotificationTest(ctx context.Context, req server.PlanNotificationTestRequestObject) (server.PlanNotificationTestResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	body, err := s.createConfigurationPlan(ctx, scope, "planNotificationTest", work.ID(req.NotificationId), req.Params.IdempotencyKey, req.Body)
	return server.PlanNotificationTest201JSONResponse{PlanCreatedJSONResponse: body}, err
}
