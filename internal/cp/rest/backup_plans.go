package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) planBackupDestination(ctx context.Context, req server.PlanBackupDestinationRequestObject) (server.PlanBackupDestinationResponseObject, error) {
	plan, err := s.planBackupConfiguration(ctx, "planBackupDestination", req.Params.IdempotencyKey, req.Body)
	return server.PlanBackupDestination201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planBackupPolicySet(ctx context.Context, req server.PlanBackupPolicySetRequestObject) (server.PlanBackupPolicySetResponseObject, error) {
	plan, err := s.planBackupConfiguration(ctx, "planBackupPolicySet", req.Params.IdempotencyKey, req.Body)
	return server.PlanBackupPolicySet201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planBackupConfiguration(ctx context.Context, action model.Action, key string, input any) (server.PlanCreatedJSONResponse, error) {
	scope, err := s.deps.BackupResources.Reader.BackupScope(ctx, Principal(ctx))
	if err != nil {
		return server.PlanCreatedJSONResponse{}, hideDenied(err)
	}
	return s.deps.PlanOperations.PlanResponse(ctx, plans.CreateRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action,
		Target: scope.Ref().OrganizationID, Input: input, IdempotencyKey: key,
	})
}

func isBackupConfiguration(op string) bool {
	return op == "planBackupDestination" || op == "planBackupPolicySet"
}
