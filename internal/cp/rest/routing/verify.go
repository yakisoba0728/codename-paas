package routing

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type VerificationTarget struct {
	Organization, Route ports.ID
	Bound               bool
	ManagedProof        func(context.Context) error
	Challenge           routing.DNSChallenge
	Observe             routing.TXTObserver
}

type Verification struct {
	Resolve func(context.Context, ports.Principal, ports.ID, ports.ID, ports.ID, ports.ID) (VerificationTarget, error)
	Clock   ports.Clock
}

func (v Verification) Verify(ctx context.Context, principal ports.Principal, request server.VerifyRouteRequestObject) (server.Verification, error) {
	if v.Resolve == nil || v.Clock == nil || !principal.Valid() {
		return server.Verification{}, errcode.ROUTE002
	}
	target, err := v.Resolve(ctx, principal, ports.ID(request.OrgId), ports.ID(request.ProjectId), ports.ID(request.EnvironmentId), ports.ID(request.RouteId))
	if err != nil {
		return server.Verification{}, err
	}
	if target.Organization != ports.ID(request.OrgId) || target.Route != ports.ID(request.RouteId) {
		return server.Verification{}, errcode.RES001
	}
	now := v.Clock.Now().UTC()
	condition := server.Condition{Type: "DNSVerified", Status: "True", Reason: "ReservationBound", LastTransitionTime: now}
	switch {
	case target.Bound:
	case target.ManagedProof != nil:
		condition.Reason = "ZoneVerified"
		err = target.ManagedProof(ctx)
	default:
		condition.Reason = "TXTVerified"
		if target.Challenge.MatchesRoute(target.Organization, target.Route) {
			_, err = target.Challenge.Verify(ctx, target.Observe, now)
		} else {
			err = errcode.ROUTE002
		}
	}
	if err != nil {
		condition.Status, condition.Reason = "False", "OwnershipUnverified"
	}
	return server.Verification{CheckedAt: now, Conditions: []server.Condition{condition}}, nil
}
