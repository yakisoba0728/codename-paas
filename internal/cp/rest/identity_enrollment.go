package rest

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type EnrollmentTokenIssuer struct {
	Mint          identity.EnrollmentMinter
	URL           server.HTTPSURL
	CAFingerprint server.Digest
}

func (h *IdentityHandlers) ConfigureEnrollmentTokens(issuer EnrollmentTokenIssuer) {
	h.enrollment = issuer
}

func (h *IdentityHandlers) createEnrollmentToken(ctx context.Context, req server.CreateTokenRequestObject, raw []byte) (server.TokenIssued, error) {
	if h.enrollment.Mint == nil {
		return server.TokenIssued{}, errcode.PLATFORM002
	}
	input, err := req.Body.AsEnrollmentTokenInput()
	if err != nil {
		return server.TokenIssued{}, errcode.REQ006
	}
	ttl := 600
	if input.TtlSeconds != nil {
		ttl = *input.TtlSeconds
	}
	if ttl < 60 || ttl > 600 {
		return server.TokenIssued{}, errcode.REQ006
	}
	ref := model.ScopeRef{InstallationID: h.operator.InstallationID(), OrganizationID: work.ID(req.OrgId)}
	scope, err := tenantScope(Principal(ctx), ref)
	if err != nil {
		return server.TokenIssued{}, err
	}
	digest, err := requestproof.Digest(raw)
	if err != nil {
		return server.TokenIssued{}, err
	}
	target := identity.EnrollmentScope{Target: work.ID(input.TargetRef.Uid), Kind: string(input.TargetRef.Kind), Roles: make([]string, len(input.Roles))}
	for i, role := range input.Roles {
		target.Roles[i] = string(role)
	}
	issued, err := h.issueTokenOnce(ctx, req, scope, digest,
		func(ctx context.Context, tx ports.TenantTx, proof ports.StepUpToken) (identity.IssuedToken, error) {
			return h.service.IssueEnrollmentRequestInTx(ctx, tx, authSession(ctx).session, target, time.Duration(ttl)*time.Second, digest, proof, h.enrollment.Mint)
		})
	if err != nil {
		return server.TokenIssued{}, err
	}
	token, err := revealOnce(issued.Value)
	return server.TokenIssued{Token: token, EnrollmentURL: &h.enrollment.URL, CaFingerprint: &h.enrollment.CAFingerprint,
		Metadata: server.TokenMetadata{Uid: server.UID(issued.ID), Kind: server.TokenMetadataKindEnrollment, ExpiresAt: issued.ExpiresAt},
	}, err
}
