package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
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
	if input.ExpectedTransition != (work.Digest{}) {
		route.ExpectedRouteTransitionDigest = input.ExpectedTransition[:]
	}
	for _, backend := range input.Backends {
		endpoint := &agentv1.BackendEndpoint{
			Uid: backend.Server.String(), PrivateAddress: backend.Address.Addr().String(), Port: uint32(backend.Address.Port()),
		}
		if backend.Revision != (work.ID{}) || backend.Placement != (work.ID{}) || backend.Target != (work.ID{}) {
			if backend.Revision == (work.ID{}) || backend.Placement == (work.ID{}) || backend.Target == (work.ID{}) {
				return nil, errcode.ROUTE002
			}
			endpoint.RevisionId, endpoint.PlacementId, endpoint.WorkloadTargetId = backend.Revision.String(), backend.Placement.String(), backend.Target.String()
		}
		route.Backends = append(route.Backends, endpoint)
	}
	return workcodec.Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: route}})
}

func DecodeEdgeRoute(input *WorkInput, resource work.ResourceRef) (work.EdgeRouteAction, error) {
	return workcodec.DecodeEdgeRoute(input, resource)
}

func RouteTransitionDigestForIntent(intent work.RouteIntent) (work.Digest, error) {
	return workcodec.RouteTransitionDigest(workcodec.RouteTransition(intent))
}
