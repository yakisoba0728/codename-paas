package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type RestartPlanner func(context.Context, ports.Principal, server.PlanAppRestartRequestObject) (server.PlanCreatedJSONResponse, error)

func (s *strictServer) planAppRestart(ctx context.Context, request server.PlanAppRestartRequestObject) (server.PlanAppRestartResponseObject, error) {
	if s.deps.PlanAppRestart == nil {
		return nil, errcode.RES001
	}
	principal := Principal(ctx)
	if s.deps.Identity != nil {
		auth := Authorization{Operation: "planAppRestart", Policy: "releases:write",
			Bearer: operationBearer(ctx), OrganizationID: work.ID(request.OrgId).String()}
		bound, credential, err := s.deps.Identity.authenticateScopedCredential(ctx, auth, "deploy")
		if err != nil {
			return nil, hideDenied(err)
		}
		if app := credential.Application; app != (ports.ID{}) && app != ports.ID(request.AppId) {
			return nil, errcode.RES001
		}
		if scope := credential.Scope; (scope.OrganizationID != (ports.ID{}) && scope.OrganizationID != ports.ID(request.OrgId)) ||
			(scope.ProjectID != (ports.ID{}) && scope.ProjectID != ports.ID(request.ProjectId)) ||
			(scope.EnvironmentID != (ports.ID{}) && scope.EnvironmentID != ports.ID(request.EnvironmentId)) {
			return nil, errcode.RES001
		}
		ctx, principal = bound, credential.Principal
	}
	body, err := s.deps.PlanAppRestart(ctx, principal, request)
	return server.PlanAppRestart201JSONResponse{PlanCreatedJSONResponse: body}, hideDenied(err)
}
