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

// EncodeKubernetesRouteWork returns the canonical Gateway profile input. The
// backend carries only the placement ID and the route's port name.
func EncodeKubernetesRouteWork(input runtime.KubernetesRouteWorkInput) ([]byte, error) {
	route := &agentv1.ApplyRoute{
		RouteId: input.Route.String(), GroupId: input.Group.String(), Host: input.Host,
		Profile: agentv1.RouteProfile_ROUTE_PROFILE_GATEWAY, Remove: input.Remove,
		Namespace: input.Namespace, GatewayName: input.GatewayName, GatewayNamespace: input.GatewayNamespace,
		GatewayListener: input.GatewayListener,
	}
	if !input.Remove {
		route.Backends = []*agentv1.BackendEndpoint{{Uid: input.Placement.String(), PortName: input.PortName}}
	}
	raw, err := workcodec.Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: route}})
	if err != nil {
		return nil, err
	}
	resource := work.ResourceRef{ID: input.Route, Generation: 1, Fence: 1}
	if decoded, err := workcodec.DecodeEnvelopeInput(raw); err != nil {
		return nil, errcode.ROUTE002
	} else if _, err := workcodec.DecodeKubernetesRoute(decoded, resource); err != nil {
		return nil, errcode.ROUTE002
	}
	return raw, nil
}

// CheckKubernetesRouteEnvelope validates a signed cluster connector route.
func CheckKubernetesRouteEnvelope(envelope *SignedEnvelope) (work.WorkKey, work.ID, workcodec.KubernetesRoute, error) {
	return workcodec.CheckKubernetesRouteEnvelope(envelope)
}

func DecodeEdgeRoute(input *WorkInput, resource work.ResourceRef) (work.EdgeRouteAction, error) {
	return workcodec.DecodeEdgeRoute(input, resource)
}

func RouteTransitionDigestForIntent(intent work.RouteIntent) (work.Digest, error) {
	return workcodec.RouteTransitionDigest(workcodec.RouteTransition(intent))
}

// BindApprovedRouteBackends fills endpoint bindings while preserving the approved work shape.
func BindApprovedRouteBackends(raw []byte, expected work.Digest, resolve func(work.ID, string, uint32) (*work.ApprovedEndpoint, error)) ([]byte, error) {
	input, err := workcodec.DecodeEnvelopeInput(raw)
	if err != nil || input.GetApplyRoute() == nil {
		return raw, errcode.ROUTE002
	}
	backends := input.GetApplyRoute().GetBackends()
	bound := 0
	for _, backend := range backends {
		id, err := work.ParseID(backend.GetUid())
		if err != nil {
			return raw, errcode.ROUTE002
		}
		endpoint, err := resolve(id, backend.GetPrivateAddress(), backend.GetPort())
		if err != nil {
			return raw, err
		}
		if endpoint == nil {
			continue
		}
		bound++
		b := endpoint.Binding
		backend.PrivateAddress, backend.Port = endpoint.Host, uint32(endpoint.Port)
		backend.RevisionId, backend.PlacementId, backend.WorkloadTargetId = b.Revision.String(), b.Placement.String(), b.Target.String()
	}
	if bound == 0 && expected == (work.Digest{}) {
		return raw, nil
	}
	if bound == 0 || bound != len(backends) {
		return raw, errcode.RUN002
	}
	if expected != (work.Digest{}) {
		input.GetApplyRoute().ExpectedRouteTransitionDigest = expected[:]
	}
	return workcodec.Canonical(input)
}
