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

func (s *strictServer) planBackupDestination(ctx context.Context, req server.PlanBackupDestinationRequestObject) (server.PlanBackupDestinationResponseObject, error) {
	plan, err := s.planBackupConfiguration(ctx, "planBackupDestination", req.Params.IdempotencyKey, work.ID{}, req.Body)
	return server.PlanBackupDestination201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planBackupPolicySet(ctx context.Context, req server.PlanBackupPolicySetRequestObject) (server.PlanBackupPolicySetResponseObject, error) {
	plan, err := s.planBackupConfiguration(ctx, "planBackupPolicySet", req.Params.IdempotencyKey, work.ID{}, req.Body)
	return server.PlanBackupPolicySet201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planBackupConfiguration(ctx context.Context, action model.Action, key string, target work.ID, input any) (server.PlanCreatedJSONResponse, error) {
	scope, err := s.deps.BackupResources.Reader.BackupScope(ctx, Principal(ctx))
	if err != nil {
		return server.PlanCreatedJSONResponse{}, hideDenied(err)
	}
	if target == (work.ID{}) {
		target = scope.Ref().OrganizationID
	}
	plan, err := s.deps.PlanOperations.PlanResponse(ctx, plans.CreateRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action,
		Target: target, Input: input, IdempotencyKey: key,
	})
	if errcode.Of(hideDenied(err)) != errcode.RES001 {
		ports.ObserveAuditOrganization(ctx, scope.Ref().OrganizationID)
	}
	return plan, err
}

func isBackupConfiguration(op string) bool {
	return op == "planBackupDestination" || op == "planBackupPolicySet" || op == "planBackupCreate" || op == "planBackupVerify"
}

func (s *strictServer) planBackupCreate(ctx context.Context, req server.PlanBackupCreateRequestObject) (server.PlanBackupCreateResponseObject, error) {
	plan, err := s.planBackupConfiguration(ctx, "planBackupCreate", req.Params.IdempotencyKey, work.ID(req.Body.PolicyRef), req.Body)
	return server.PlanBackupCreate201JSONResponse{PlanCreatedJSONResponse: plan}, err
}

func (s *strictServer) planBackupVerify(ctx context.Context, req server.PlanBackupVerifyRequestObject) (server.PlanBackupVerifyResponseObject, error) {
	plan, err := s.planBackupConfiguration(ctx, "planBackupVerify", req.Params.IdempotencyKey, work.ID(req.BackupId), req.Body)
	return server.PlanBackupVerify201JSONResponse{PlanCreatedJSONResponse: plan}, err
}
