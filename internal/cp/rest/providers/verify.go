package providers

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type CheckAccount func(context.Context) (ports.ScopeReport, error)

type Verification struct {
	Resolve func(context.Context, ports.Principal, ports.ID, ports.ProviderAccountRef) (CheckAccount, error)
	Clock   ports.Clock
}

func (v Verification) Verify(ctx context.Context, principal ports.Principal, request server.VerifyProviderAccountRequestObject) (server.Verification, error) {
	if v.Resolve == nil || v.Clock == nil || !principal.Valid() {
		return server.Verification{}, errcode.PROVIDER001
	}
	check, err := v.Resolve(ctx, principal, ports.ID(request.OrgId), ports.ProviderAccountRef(request.ProviderAccountId))
	if err != nil {
		return server.Verification{}, err
	}
	if check == nil {
		return server.Verification{}, errcode.PROVIDER001
	}
	evidence, err := check(ctx)
	if err != nil {
		return server.Verification{}, err
	}
	if evidence.Account != ports.ProviderAccountRef(request.ProviderAccountId) {
		return server.Verification{}, errcode.PROVIDER001
	}
	now := v.Clock.Now().UTC()
	condition := server.Condition{Type: "ProviderScopeVerified", Status: "True", Reason: "ScopeVerified", LastTransitionTime: now}
	if !evidence.Verified {
		condition.Status, condition.Reason = "False", "ScopeUnverified"
	}
	return server.Verification{CheckedAt: now, Conditions: []server.Condition{condition}}, nil
}
