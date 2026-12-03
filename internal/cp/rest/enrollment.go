package rest

import (
	"context"
	"crypto/sha256"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) approveEnrollment(ctx context.Context, req server.ApproveEnrollmentRequestObject) (server.ApproveEnrollmentResponseObject, error) {
	f := s.deps.Fleet
	scope, err := f.scope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	fingerprint, err := requestDigest(req.Body.Fingerprint)
	if err != nil || fingerprint == (work.Digest{}) {
		return nil, errcode.REQ006
	}
	body, err := plans.CanonicalInput(req.Body)
	if err != nil {
		return nil, err
	}
	proof := secretvalue.New([]byte(stepUpPrefix + req.Params.CodenameStepUp))
	defer proof.Destroy()
	var incident work.ID
	if req.Body.QuarantineIncidentId != nil {
		incident = work.ID(*req.Body.QuarantineIncidentId)
	}
	enrollment := work.ID(req.EnrollmentId)
	value, err := f.Enrollment.ApproveEnrollment(ctx, scope, s.deps.Identity.service, ports.EnrollmentDecision{
		ID: enrollment, Incident: incident, BaseGeneration: req.Body.BaseGeneration, Fingerprint: fingerprint,
		RequestDigest: sha256.Sum256(body), Intent: trust.EnrollmentApprovalDigest(enrollment, scope.Ref().OrganizationID, fingerprint, incident),
		IdempotencyKey: req.Params.IdempotencyKey, Proof: proof, Session: authSession(ctx).session,
	})
	return server.ApproveEnrollment200JSONResponse(fleetEnrollmentView(scope, value)), err
}

func (s *strictServer) releaseAgentQuarantine(ctx context.Context, req server.ReleaseAgentQuarantineRequestObject) (server.ReleaseAgentQuarantineResponseObject, error) {
	f := s.deps.Fleet
	scope, err := f.scope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	body, err := plans.CanonicalInput(req.Body)
	if err != nil {
		return nil, err
	}
	proof := secretvalue.New([]byte(stepUpPrefix + req.Params.CodenameStepUp))
	defer proof.Destroy()
	release, err := f.Quarantine.ReleaseAgentQuarantine(ctx, scope, s.deps.Identity.service, ports.AgentQuarantineDecision{
		Agent: work.ID(req.AgentId), Incident: work.ID(req.Body.IncidentId), RequestDigest: sha256.Sum256(body),
		IdempotencyKey: req.Params.IdempotencyKey, Proof: proof, Session: authSession(ctx).session,
	})
	if err != nil {
		return nil, err
	}
	value, err := operationResponse(OperationView{Operation: release.Operation, Subject: work.ID(req.AgentId),
		SubjectKind: "Agent", CreatedAt: release.CreatedAt, UpdatedAt: release.FinishedAt}, ports.RequestIDFromContext(ctx))
	return server.ReleaseAgentQuarantine200JSONResponse(value), err
}
