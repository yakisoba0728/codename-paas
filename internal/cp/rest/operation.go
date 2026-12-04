package rest

import (
	"bytes"
	"context"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type OperationReader func(context.Context, ports.Principal, model.ScopeRef, work.ID, work.ID) (OperationView, error)

type OperationView struct {
	Operation                     ports.Operation
	Subject, Release, Application work.ID
	SubjectKind, FailureClass     string
	FailureCode                   errcode.Code
	CreatedAt, UpdatedAt          time.Time
}

func (s *strictServer) getOperation(ctx context.Context, request server.GetOperationRequestObject) (server.GetOperationResponseObject, error) {
	if s.deps.Identity == nil || s.deps.ReadOperation == nil {
		return nil, errcode.RES001
	}
	token := operationBearer(ctx)
	credential, err := s.deps.Identity.readCredential(ctx, token)
	if err != nil {
		return nil, err
	}
	view, err := s.deps.ReadOperation(ctx, credential.Principal, credential.Scope, credential.Application, work.ID(request.OperationId))
	if err != nil {
		return nil, err
	}
	body, err := operationResponse(view, ports.RequestIDFromContext(ctx))
	return server.GetOperation200JSONResponse{Body: body}, err
}

func (h *IdentityHandlers) readCredential(ctx context.Context, token secretvalue.Value) (identity.AuthenticatedToken, error) {
	_, credential, err := h.authenticateCredential(ctx, Authorization{Bearer: token, Operation: "getOperation"})
	if err != nil || credential.Principal.Kind() == model.SubjectHuman {
		return credential, err
	}
	if !slices.Contains(credential.Permissions, "operations:read") ||
		(credential.Principal.Kind() == model.SubjectAutomation && credential.Kind == identity.TokenAI && !slices.Contains(credential.Toolsets, "read")) {
		return identity.AuthenticatedToken{}, errcode.RES001
	}
	return credential, nil
}

func (h *IdentityHandlers) authenticateCredential(ctx context.Context, auth Authorization) (context.Context, identity.AuthenticatedToken, error) {
	var kind identity.TokenKind
	err := auth.Bearer.Reveal(func(raw []byte) error {
		switch {
		case bytes.HasPrefix(raw, []byte("cdn_pat_")):
			kind = identity.TokenPAT
		case bytes.HasPrefix(raw, []byte("cdn_ci_")):
			kind = identity.TokenCI
		case bytes.HasPrefix(raw, []byte("cdn_ai_")):
			kind = identity.TokenAI
		}
		return nil
	})
	if err != nil {
		return ctx, identity.AuthenticatedToken{}, errcode.AUTH001
	}
	if kind == "" {
		ctx, principal, err := h.authorize(ctx, auth)
		return ctx, identity.AuthenticatedToken{Principal: principal}, err
	}
	peer, _ := netip.ParseAddr(PeerAddress(ctx))
	credential, err := h.service.AuthenticateToken(ctx, kind, auth.Bearer, peer)
	if err != nil {
		observeAuthFailure(ctx, err, "invalid")
		return ctx, credential, err
	}
	observeCredential(ctx, credential.Principal, credential.Scope.OrganizationID)
	// Account against the credential's tenant before checking the requested
	// organization. Accounting never depends on the target's existence.
	if kind == identity.TokenAI && auth.Operation != "" {
		if err := h.countAIRequest(ctx, auth.Operation, credential); err != nil {
			return ctx, credential, err
		}
	}
	if auth.OrganizationID != "" && auth.OrganizationID != credential.Scope.OrganizationID.String() {
		return ctx, credential, errcode.RES001
	}
	return ctx, credential, nil
}

func (h *IdentityHandlers) countAIRequest(ctx context.Context, operation string, credential identity.AuthenticatedToken) error {
	budget, counted := aiRequestBudget(operation)
	if !counted {
		return nil
	}
	scope, err := tenantScope(credential.Principal, credential.Scope)
	if err != nil {
		return err
	}
	return h.backend.CountAIRequest(ctx, scope, model.Action(operation), budget)
}

// An apply is counted here, not in its own transaction, so one that is refused still spends the budget.
func aiRequestBudget(operation string) (ports.RequestBudget, bool) {
	rule, known := policy.Lookup(model.Action(operation))
	switch {
	case operation == mcpToolGrantOperation || known && rule.Risk == model.RiskRead:
		return ports.RequestBudget{Purpose: "ai-read", Limit: 120, Window: time.Minute}, true
	case strings.HasPrefix(operation, "plan"):
		return ports.RequestBudget{Purpose: "ai-plan", Limit: 20, Window: time.Minute}, true
	case operation == "applyChangePlan":
		return ports.RequestBudget{Purpose: "ai-apply", Limit: 10, Window: 10 * time.Minute}, true
	default:
		return ports.RequestBudget{}, false
	}
}

func operationResponse(view OperationView, requestID model.RequestID) (server.Operation, error) {
	op := view.Operation
	if op.Generation > math.MaxInt64 {
		return server.Operation{}, errcode.PLATFORM001
	}
	ref := server.SubjectRef{Kind: server.SubjectRefKind(view.SubjectKind), Uid: server.UID(view.Subject)}
	if ref.Kind == "resource" {
		ref = server.SubjectRef{Kind: "Operation", Uid: server.UID(op.ID)}
	}
	status := &server.OperationStatus{Phase: server.OperationPhase(op.Status.Phase), ReleaseRef: optionalUID(view.Release),
		Conditions: []server.Condition{}}
	if op.Status.Reason != "" {
		reason := server.OperationStatusReason(op.Status.Reason)
		status.Reason = &reason
	}
	if view.FailureClass != "" {
		status.FailureClass = &view.FailureClass
	}
	switch view.FailureClass {
	case model.FailureResourceUnavailable:
		problem, err := errcode.ToProblem(resourceUnavailableCode(view.FailureCode), work.ID(requestID).String())
		if err != nil {
			return server.Operation{}, err
		}
		operation := server.UID(op.ID)
		status.Problem = &server.Problem{Type: problem.Type, Code: string(problem.Code), Status: problem.Status,
			Title: problem.Title, Detail: problem.Detail, OperationRef: &operation, RequestId: server.UID(requestID), Retryable: problem.Retryable, Instance: problem.Instance}
	case model.FailureExecutorUnavailable:
		status.Conditions = append(status.Conditions, server.Condition{Type: "ExecutorAvailable", Status: server.ConditionStatusFalse,
			Reason: "ExecutorUnavailable", LastTransitionTime: view.UpdatedAt})
	case model.FailureProviderUnavailable:
		status.Conditions = append(status.Conditions, server.Condition{Type: "ProviderAvailable", Status: server.ConditionStatusFalse,
			Reason: "ProviderUnavailable", LastTransitionTime: view.UpdatedAt})
	}
	if op.Status.Phase == model.OperationFailed && (view.FailureCode == errcode.BUILD001 || view.FailureCode == errcode.BUILD002) {
		problem, err := errcode.BuildProblem(view.FailureCode, work.ID(requestID).String())
		if err != nil {
			return server.Operation{}, err
		}
		operation := server.UID(op.ID)
		status.Problem = &server.Problem{Type: problem.Type, Code: string(problem.Code), Status: problem.Status,
			Title: problem.Title, Detail: problem.Detail, OperationRef: &operation, RequestId: server.UID(requestID),
			Retryable: problem.Retryable, Instance: problem.Instance, Remedies: &[]server.Remedy{{Action: "fixInput"}}}
	}
	if op.Status.Reason == model.ReasonRiskEscalated {
		problem, err := errcode.ToProblem(errcode.PLAN003, work.ID(requestID).String())
		if err != nil {
			return server.Operation{}, err
		}
		title := "승인 뒤 위험 상향"
		detail := op.Status.Detail
		if detail == "" {
			detail = title
		}
		operationID := server.UID(op.ID)
		status.Problem = &server.Problem{
			Type: problem.Type, Code: string(problem.Code), Status: problem.Status,
			Title: title, Detail: detail, Retryable: problem.Retryable, Instance: problem.Instance,
			RequestId: server.UID(requestID), OperationRef: &operationID,
		}
	}
	plan := optionalUID(work.ID(op.PlanID))
	if op.Action == "releaseAgentQuarantine" || op.Action == "approveEnrollment" {
		plan = nil
	}
	return server.Operation{ApiVersion: "codename.example/v1alpha1", Kind: "Operation",
		Metadata: server.ScopedMetadata{Uid: server.UID(op.ID), Name: work.ID(op.ID).String(),
			Org: optionalUID(op.Scope.OrganizationID), Project: optionalUID(op.Scope.ProjectID),
			Environment: optionalUID(op.Scope.EnvironmentID), Generation: server.Generation(op.Generation), ResourceVersion: "rv-1",
			CreatedAt: view.CreatedAt, UpdatedAt: view.UpdatedAt},
		Spec:   server.OperationSpec{Type: string(op.Action), PlanRef: plan, SubjectRef: ref},
		Status: status}, nil
}

func resourceUnavailableCode(code errcode.Code) errcode.Code {
	if code == errcode.RES002 {
		return code
	}
	return errcode.RUN002
}
