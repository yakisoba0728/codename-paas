package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/cp/rest/release"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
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
	if s.config.IsolationProfile == "evaluation" && req.Body != nil && req.Body.Git != nil {
		return nil, errcode.WithDetail(errcode.RUN002, "evaluation 프로필은 이미지 배포 전용입니다. Git 빌드에는 빌더 메모리 2 GiB 이상이 필요합니다.")
	}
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

func (s *strictServer) approveApprovalBatch(ctx context.Context, req server.ApproveApprovalBatchRequestObject) (server.ApproveApprovalBatchResponseObject, error) {
	requested := make([]release.BatchApprovalItem, 0, len(req.Body.Items))
	for _, item := range req.Body.Items {
		digest, err := requestDigest(item.PlanDigest)
		if err != nil {
			return nil, err
		}
		requested = append(requested, release.BatchApprovalItem{ID: work.ID(item.ApprovalId), Digest: digest})
	}
	proof := secretString(new(stepUpPrefix + req.Params.CodenameStepUp))
	defer proof.Destroy()
	items, err := s.deps.Releases.ApprovalBatch(ctx, s.deps.PlanOperations, Principal(ctx), authSession(ctx).session, proof, req.Params.IdempotencyKey, requested)
	return server.ApproveApprovalBatch200JSONResponse{Items: items}, hideDenied(err)
}

func (s *strictServer) planAdoptOperationTransition(ctx context.Context, req server.PlanAdoptOperationTransitionRequestObject) (server.PlanAdoptOperationTransitionResponseObject, error) {
	return s.deps.PlanOperations.PlanTransitionAdoption(ctx, Principal(ctx), req)
}
