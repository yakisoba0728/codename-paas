package bootstrap

import (
	"context"
	"net/netip"
	"os"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	verifyroute "github.com/codename-dev/codename/internal/cp/rest/routing"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func configuredRouteObserver() (routing.TXTObserver, error) {
	authority, recursive := os.Getenv("CODENAME_ROUTE_AUTHORITY_IP"), os.Getenv("CODENAME_ROUTE_RECURSOR_IP")
	if authority == "" && recursive == "" {
		return nil, nil
	}
	authIP, authErr := netip.ParseAddr(authority)
	recIP, recErr := netip.ParseAddr(recursive)
	if authErr != nil || recErr != nil {
		return nil, errAPIConfiguration
	}
	return RouteTXT(authIP, recIP)
}

func routeVerifier(releases ReleaseDependencies, inventory *postgres.PlanStore, clock ports.Clock) verifyroute.Verification {
	return verifyroute.Verification{Clock: clock, Resolve: func(ctx context.Context, principal ports.Principal, org, project, environment, route work.ID) (verifyroute.VerificationTarget, error) {
		scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, model.ScopeRef{InstallationID: releases.Installation,
			OrganizationID: org, ProjectID: project, EnvironmentID: environment})
		if err != nil {
			return verifyroute.VerificationTarget{}, errcode.RES001
		}
		routes, err := inventory.Routes(ctx, ports.EdgeQuery{Scope: scope, ID: route, Limit: 1, AsOf: clock.Now()})
		if err != nil {
			return verifyroute.VerificationTarget{}, err
		}
		if len(routes) != 1 || routes[0].ID != route {
			return verifyroute.VerificationTarget{}, errcode.RES001
		}
		claim := ports.HostClaim{Installation: releases.Installation, Organization: org, Route: route, Host: runtime.ApprovedHostname(routes[0].Host)}
		bound, challenge, err := releases.Store.RouteOwnership(scope).VerificationEvidence(ctx, claim)
		return verifyroute.VerificationTarget{Organization: org, Route: route, Bound: bound,
			Challenge: routing.ReadDNSChallenge(claim, challenge), Observe: releases.ObserveRouteTXT}, err
	}}
}
