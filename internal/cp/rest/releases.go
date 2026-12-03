package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/cp/rest/release"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
)

func (s *strictServer) listRelease(ctx context.Context, req server.ListReleaseRequestObject) (server.ListReleaseResponseObject, error) {
	return s.deps.Releases.ListRelease(ctx, Principal(ctx), req)
}

func (s *strictServer) getRelease(ctx context.Context, req server.GetReleaseRequestObject) (server.GetReleaseResponseObject, error) {
	return s.deps.Releases.GetRelease(ctx, Principal(ctx), req)
}

func (s *strictServer) listRevision(ctx context.Context, req server.ListRevisionRequestObject) (server.ListRevisionResponseObject, error) {
	return s.deps.Releases.ListRevision(ctx, Principal(ctx), req)
}

func (s *strictServer) getRevision(ctx context.Context, req server.GetRevisionRequestObject) (server.GetRevisionResponseObject, error) {
	return s.deps.Releases.GetRevision(ctx, Principal(ctx), req)
}

func (s *strictServer) planAppDeploy(ctx context.Context, req server.PlanAppDeployRequestObject) (server.PlanAppDeployResponseObject, error) {
	return s.deps.Releases.PlanAppDeploy(ctx, Principal(ctx), req)
}

func (s *strictServer) planReleaseRollback(ctx context.Context, req server.PlanReleaseRollbackRequestObject) (server.PlanReleaseRollbackResponseObject, error) {
	return s.deps.Releases.PlanReleaseRollback(ctx, Principal(ctx), req)
}

func (s *strictServer) getChangePlan(ctx context.Context, req server.GetChangePlanRequestObject) (server.GetChangePlanResponseObject, error) {
	return s.deps.PlanOperations.Get(ctx, Principal(ctx), req)
}

func (s *strictServer) applyChangePlan(ctx context.Context, req server.ApplyChangePlanRequestObject) (server.ApplyChangePlanResponseObject, error) {
	session := authSession(ctx).session
	if proof := req.Params.CodenameStepUp; proof != nil {
		req.Params.CodenameStepUp = new(stepUpPrefix + *proof)
	}
	return s.deps.PlanOperations.Apply(ctx, Principal(ctx), session, req)
}

func (s *strictServer) listApproval(ctx context.Context, req server.ListApprovalRequestObject) (server.ListApprovalResponseObject, error) {
	return s.deps.Releases.ListApprovals(ctx, s.deps.PlanOperations, Principal(ctx), req)
}

func (s *strictServer) getApproval(ctx context.Context, req server.GetApprovalRequestObject) (server.GetApprovalResponseObject, error) {
	return s.deps.Releases.GetApproval(ctx, s.deps.PlanOperations, Principal(ctx), req)
}

func (s *strictServer) approveApproval(ctx context.Context, req server.ApproveApprovalRequestObject) (server.ApproveApprovalResponseObject, error) {
	session := authSession(ctx).session
	decision, err := s.deps.Releases.DecideApproval(ctx, s.deps.PlanOperations, Principal(ctx), session, release.ApprovalDecision{
		Organization: req.OrgId, ID: req.ApprovalId, IfMatch: req.Params.IfMatch, StepUp: stepUpPrefix + req.Params.CodenameStepUp, Key: req.Params.IdempotencyKey,
	})
	return server.ApproveApproval200JSONResponse(decision), err
}

func (s *strictServer) denyApproval(ctx context.Context, req server.DenyApprovalRequestObject) (server.DenyApprovalResponseObject, error) {
	session := authSession(ctx).session
	decision, err := s.deps.Releases.DecideApproval(ctx, s.deps.PlanOperations, Principal(ctx), session, release.ApprovalDecision{
		Organization: req.OrgId, ID: req.ApprovalId, IfMatch: req.Params.IfMatch, StepUp: stepUpPrefix + req.Params.CodenameStepUp, Key: req.Params.IdempotencyKey, Deny: true,
	})
	return server.DenyApproval200JSONResponse(decision), err
}

func (s *strictServer) planResolveHeldOperation(ctx context.Context, req server.PlanResolveHeldOperationRequestObject) (server.PlanResolveHeldOperationResponseObject, error) {
	return s.deps.PlanOperations.PlanHeldResolution(ctx, Principal(ctx), req)
}
