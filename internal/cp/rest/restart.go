package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type RestartPlanner func(context.Context, ports.Principal, server.PlanAppRestartRequestObject) (server.PlanCreatedJSONResponse, error)

func (s *strictServer) planAppRestart(ctx context.Context, request server.PlanAppRestartRequestObject) (server.PlanAppRestartResponseObject, error) {
	if s.deps.PlanAppRestart == nil {
		return nil, errcode.RES001
	}
	body, err := s.deps.PlanAppRestart(ctx, Principal(ctx), request)
	return server.PlanAppRestart201JSONResponse{PlanCreatedJSONResponse: body}, hideDenied(err)
}
