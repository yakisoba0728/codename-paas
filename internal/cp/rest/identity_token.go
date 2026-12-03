package rest

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const stepUpPrefix = "cdn_step_"

type tokenInput struct {
	Kind              identity.TokenKind `json:"kind"`
	Project           *server.UID        `json:"projectRef"`
	Environment       *server.UID        `json:"environmentRef"`
	Application       *server.UID        `json:"applicationRef"`
	Scopes            []string           `json:"scopes"`
	Toolsets          []string           `json:"toolsets"`
	Risk              model.Risk         `json:"risk"`
	Allowlist         []string           `json:"ipAllowlist"`
	TTL               int                `json:"ttlSeconds"`
	PlanDigest        string             `json:"planDigest"`
	MaxChanges        int                `json:"maxChanges"`
	AcceptSecretInput bool               `json:"acceptSecretInput"`
}

func (h *IdentityHandlers) tokenSpec(ctx context.Context, org work.ID, body tokenInput) (identity.TokenSpec, model.TenantScope, error) {
	if !allowsSecretInput(body) {
		return identity.TokenSpec{}, model.TenantScope{}, errcode.AUTH002
	}
	ref := model.ScopeRef{InstallationID: h.operator.InstallationID(), OrganizationID: org,
		ProjectID: uidValue(body.Project), EnvironmentID: uidValue(body.Environment)}
	principal := Principal(ctx)
	if body.Kind == identity.TokenConfirmation {
		project, err := h.backend.ResolveEnvironment(ctx, ref.OrganizationID, ref.EnvironmentID, principal)
		if err != nil {
			return identity.TokenSpec{}, model.TenantScope{}, err
		}
		ref.ProjectID = project
	}
	scope, err := tenantScope(principal, ref)
	if err != nil {
		return identity.TokenSpec{}, scope, err
	}
	spec := identity.TokenSpec{Kind: body.Kind, Scope: ref, Application: uidValue(body.Application), Permissions: body.Scopes,
		Toolsets: body.Toolsets, Risk: body.Risk, TTL: time.Duration(body.TTL) * time.Second, MaxChanges: body.MaxChanges}
	for _, value := range body.Allowlist {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return spec, scope, errcode.REQ006
		}
		spec.IPs = append(spec.IPs, prefix)
	}
	if body.PlanDigest != "" {
		spec.PlanDigest, err = requestDigest(body.PlanDigest)
		if err != nil {
			return spec, scope, err
		}
		spec.PlanID, err = h.backend.ResolvePlanDigest(ctx, scope, spec.PlanDigest)
	}
	return spec, scope, err
}

func allowsSecretInput(body tokenInput) bool {
	writeValue := slices.Contains(body.Scopes, "secrets:write-value")
	return body.AcceptSecretInput == writeValue && (!writeValue || body.Kind == identity.TokenAI)
}

func (h *IdentityHandlers) createToken(ctx context.Context, request server.CreateTokenRequestObject) (server.TokenIssued, error) {
	body, err := request.Body.MarshalJSON()
	if err != nil {
		return server.TokenIssued{}, errcode.REQ006
	}
	var input tokenInput
	if json.Unmarshal(body, &input) != nil {
		return server.TokenIssued{}, errcode.REQ006
	}
	if input.Kind == identity.TokenEnrollment {
		return h.createEnrollmentToken(ctx, request, body)
	}
	spec, scope, err := h.tokenSpec(ctx, work.ID(request.OrgId), input)
	if err != nil {
		return server.TokenIssued{}, err
	}
	digest, err := requestproof.Digest(body)
	if err != nil {
		return server.TokenIssued{}, err
	}
	issued, err := h.issueTokenOnce(ctx, request, scope, digest,
		func(ctx context.Context, tx ports.TenantTx, proof ports.StepUpToken) (identity.IssuedToken, error) {
			return h.service.IssueTokenRequestInTx(ctx, tx, authSession(ctx).session, spec, digest, proof)
		})
	if err != nil {
		return server.TokenIssued{}, err
	}
	token, err := revealOnce(issued.Value)
	scopes := make([]server.Scope, len(spec.Permissions))
	for i, scope := range spec.Permissions {
		scopes[i] = server.Scope(scope)
	}
	return server.TokenIssued{Token: token, Metadata: server.TokenMetadata{
		Uid: server.UID(issued.ID), Kind: server.TokenMetadataKind(spec.Kind), ExpiresAt: issued.ExpiresAt,
		ProjectRef: optionalUID(spec.Scope.ProjectID), EnvironmentRef: optionalUID(spec.Scope.EnvironmentID), Scopes: &scopes,
	}}, err
}

func (h *IdentityHandlers) issueTokenOnce(ctx context.Context, req server.CreateTokenRequestObject, scope model.TenantScope,
	digest work.Digest, issue func(context.Context, ports.TenantTx, ports.StepUpToken) (identity.IssuedToken, error)) (identity.IssuedToken, error) {
	proof := secretvalue.New([]byte(stepUpPrefix + req.Params.CodenameStepUp))
	defer proof.Destroy()
	var issued identity.IssuedToken
	err := h.backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		result, err := h.backend.FindTokenReplay(ctx, tx, "createToken", req.Params.IdempotencyKey, digest)
		if err != nil {
			return err
		}
		if result != (work.ID{}) {
			// The credential was revealed once, so a retry only learns that issuance was accepted.
			return errcode.AUTH005
		}
		issued, err = issue(ctx, tx, proof)
		if err != nil {
			return err
		}
		return h.backend.RecordTokenReplay(ctx, tx, "createToken", req.Params.IdempotencyKey, digest, issued.ID)
	})
	if err != nil {
		issued.Value.Destroy()
	}
	return issued, err
}

func optionalUID(value work.ID) *server.UID {
	if value == (work.ID{}) {
		return nil
	}
	uid := server.UID(value)
	return &uid
}

func (s *strictServer) revokeToken(ctx context.Context, request server.RevokeTokenRequestObject) (server.RevokeTokenResponseObject, error) {
	h := s.deps.Identity
	if h == nil {
		return nil, errcode.RES001
	}
	ref := model.ScopeRef{InstallationID: h.operator.InstallationID(), OrganizationID: work.ID(request.OrgId)}
	scope, err := tenantScope(Principal(ctx), ref)
	if err != nil {
		return nil, err
	}
	fingerprint, err := identity.RevokeTokenReplayDigest(ref, work.ID(request.TokenId))
	if err != nil {
		return nil, err
	}
	proof := secretvalue.New([]byte(stepUpPrefix + request.Params.CodenameStepUp))
	defer proof.Destroy()
	var revoked identity.RevokedToken
	err = h.backend.InTenantTx(ctx, scope, ports.Revocation, func(ctx context.Context, tx ports.TenantTx) error {
		var replayed bool
		findReplay := func(ctx context.Context) (work.ID, error) {
			result, err := h.backend.FindTokenReplay(ctx, tx, "revokeToken", request.Params.IdempotencyKey, fingerprint)
			replayed = result != (work.ID{})
			return result, err
		}
		var err error
		revoked, err = h.service.RevokeTokenWithMetadataInTx(ctx, tx, authSession(ctx).session, work.ID(request.TokenId), proof, findReplay)
		if err != nil || replayed {
			return err
		}
		return h.backend.RecordTokenReplay(ctx, tx, "revokeToken", request.Params.IdempotencyKey, fingerprint, revoked.ID)
	})
	if err != nil {
		return nil, err
	}
	return server.RevokeToken200JSONResponse{
		Uid: server.UID(revoked.ID), Kind: server.TokenMetadataKind(revoked.Kind), ExpiresAt: revoked.ExpiresAt, RevokedAt: &revoked.RevokedAt,
		ProjectRef: optionalUID(revoked.Scope.ProjectID), EnvironmentRef: optionalUID(revoked.Scope.EnvironmentID),
	}, nil
}
