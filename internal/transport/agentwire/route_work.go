package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func EncodeRouteWork(input runtime.RouteWorkInput) ([]byte, error) {
	profile := map[string]agentv1.RouteProfile{
		"edge": agentv1.RouteProfile_ROUTE_PROFILE_EDGE, "tunnel": agentv1.RouteProfile_ROUTE_PROFILE_TUNNEL,
	}[input.Profile]
	if profile == agentv1.RouteProfile_ROUTE_PROFILE_UNSPECIFIED {
		return nil, errcode.ROUTE002
	}
	route := &agentv1.ApplyRoute{
		RouteId: input.Route.String(), GroupId: input.Group.String(), Host: input.Host, Profile: profile, Remove: input.Remove,
	}
	for _, backend := range input.Backends {
		route.Backends = append(route.Backends, &agentv1.BackendEndpoint{
			Uid: backend.Server.String(), PrivateAddress: backend.Address.Addr().String(), Port: uint32(backend.Address.Port()),
		})
	}
	return workcodec.Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: route}})
}
