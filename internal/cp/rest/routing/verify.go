package routing

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type Verification struct {
	Resolve func(context.Context, ports.Principal, server.VerifyRouteRequestObject) (routing.DNSChallenge, routing.TXTObserver, error)
	Clock   ports.Clock
}

func (v Verification) Verify(ctx context.Context, principal ports.Principal, request server.VerifyRouteRequestObject) (server.Verification, error) {
	if v.Resolve == nil || v.Clock == nil || !principal.Valid() {
		return server.Verification{}, errcode.ROUTE002
	}
	challenge, observe, err := v.Resolve(ctx, principal, request)
	if err != nil {
		return server.Verification{}, err
	}
	if !challenge.MatchesRoute(ports.ID(request.OrgId), ports.ID(request.RouteId)) {
		return server.Verification{}, errcode.RES001
	}
	_, err = challenge.Verify(ctx, observe, v.Clock.Now())
	now := v.Clock.Now().UTC()
	condition := server.Condition{Type: "DNSVerified", Status: "True", Reason: "TXTVerified", LastTransitionTime: now}
	if err != nil {
		condition.Status, condition.Reason = "False", "OwnershipUnverified"
	}
	return server.Verification{CheckedAt: now, Conditions: []server.Condition{condition}}, nil
}
