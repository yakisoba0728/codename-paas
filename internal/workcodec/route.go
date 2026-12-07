package workcodec

import (
	"net/netip"
	"slices"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	EdgeRouteCapability        = "apply-route"
	EdgeRouteBindingCapability = "route-backend-binding"
	// KubernetesGatewayRouteCapability is agreed by a cluster connector that
	// applies signed Gateway profile routes (D-029 supplement).
	KubernetesGatewayRouteCapability = "kubernetes-gateway-route"
	// RouteServingCertificateCapability is agreed by both peers before a route
	// report carries ResourceObservation.serving_certificate (D-014, 2026-12-08).
	RouteServingCertificateCapability = "route-serving-certificate"
)

func EdgeRouteRequirement() ActionRequirement {
	return ActionRequirement{Version: "0.3.0", Capability: EdgeRouteCapability}
}

func EdgeHello(installation, org, agent, target work.ID, enrollment, trust uint64) *Hello {
	return &Hello{InstallationId: installation.String(), OrgId: org.String(), AgentId: agent.String(), TargetId: target.String(),
		TargetKind: agentv1.TargetKind_TARGET_KIND_SERVER, Roles: []agentv1.AgentRole{agentv1.AgentRole_AGENT_ROLE_EDGE},
		EnrollmentGeneration: enrollment, TrustGeneration: trust}
}

// BindEdgeRoute is called after the outbound session verifies the signed envelope.
func BindEdgeRoute(envelope *SignedEnvelope) (work.VerifiedEnvelope, error) {
	if envelope == nil || envelope.Role != agentv1.AgentRole_AGENT_ROLE_EDGE ||
		envelope.TargetKind != agentv1.TargetKind_TARGET_KIND_SERVER ||
		envelope.Scope != agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	key, agent, resource, err := edgeRouteIDs(envelope)
	if err != nil {
		return work.VerifiedEnvelope{}, err
	}
	action, err := DecodeEdgeRoute(envelope.Input, resource)
	if err != nil {
		return work.VerifiedEnvelope{}, err
	}
	if err := CheckEnvelopeDigests(envelope); err != nil {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: agent}
	return work.BindVerifiedEnvelope(key, target, action, work.Digest(envelope.WorkDigest))
}

func edgeRouteIDs(envelope *SignedEnvelope) (work.WorkKey, work.ID, work.ResourceRef, error) {
	values := []string{envelope.InstallationId, envelope.OrgId, envelope.OperationId,
		envelope.TargetId, envelope.AgentId, envelope.ResourceId}
	var ids [6]work.ID
	for index, value := range values {
		id, err := work.ParseID(value)
		if err != nil || id == (work.ID{}) {
			return work.WorkKey{}, work.ID{}, work.ResourceRef{}, ErrWorkDenied
		}
		ids[index] = id
	}
	key := work.WorkKey{InstallationID: ids[0], OrganizationID: ids[1], OperationID: ids[2],
		TargetID: ids[3], Step: work.StepNumber(envelope.Step)}
	resource := work.ResourceRef{ID: ids[5], Generation: work.Generation(envelope.ResourceGeneration),
		Fence: work.ResourceFence(envelope.ResourceFence)}
	return key, ids[4], resource, nil
}

func DecodeEdgeRoute(input *agentv1.WorkInput, resource work.ResourceRef) (work.EdgeRouteAction, error) {
	route := input.GetApplyRoute()
	if route == nil || !work.ValidResource(resource) || route.RouteId != resource.ID.String() ||
		route.Namespace != "" || route.GatewayListener != "" ||
		route.GatewayName != "" || route.GatewayNamespace != "" || route.TlsSecretName != "" ||
		route.Remove != (len(route.Backends) == 0) || len(route.Backends) > 32 {
		return work.EdgeRouteAction{}, ErrWorkDenied
	}
	profile, ok := edgeRouteProfile(route.Profile)
	if !ok {
		return work.EdgeRouteAction{}, ErrWorkDenied
	}
	group, err := work.ParseID(route.GroupId)
	host, hostErr := validate.DNSName(route.Host)
	if err != nil || group == (work.ID{}) || hostErr != nil || host != route.Host {
		return work.EdgeRouteAction{}, ErrWorkDenied
	}
	intent := work.RouteIntent{Resource: resource, Hostname: work.ApprovedHostname(host)}
	backends, bound, err := edgeRouteBackends(route.Backends)
	if err != nil {
		return work.EdgeRouteAction{}, err
	}
	intent.Backends = backends
	if bound {
		intent.Group = group
	}
	expected, ok := expectedTransition(route.ExpectedRouteTransitionDigest, bound)
	if !ok {
		return work.EdgeRouteAction{}, ErrWorkDenied
	}
	return work.EdgeRouteAction{Intent: intent, Remove: route.Remove, Profile: profile, ExpectedTransition: expected}, nil
}

// edgeRouteProfile names the node route profile. Only the edge and tunnel
// profiles are served by an edge node.
func edgeRouteProfile(profile agentv1.RouteProfile) (string, bool) {
	switch profile {
	case agentv1.RouteProfile_ROUTE_PROFILE_EDGE:
		return "edge", true
	case agentv1.RouteProfile_ROUTE_PROFILE_TUNNEL:
		return "tunnel", true
	case agentv1.RouteProfile_ROUTE_PROFILE_UNSPECIFIED, agentv1.RouteProfile_ROUTE_PROFILE_GATEWAY, agentv1.RouteProfile_ROUTE_PROFILE_INGRESS:
		return "", false
	default:
		return "", false
	}
}

// edgeRouteBackends decodes route backends with unique canonical uids. Either
// every backend carries a transition binding or none does; bound reports which.
func edgeRouteBackends(backends []*agentv1.BackendEndpoint) ([]work.ApprovedEndpoint, bool, error) {
	var endpoints []work.ApprovedEndpoint
	bound := false
	seen := make(map[string]bool, len(backends))
	for i, backend := range backends {
		if !validTransitionID(backend.GetUid()) || seen[backend.GetUid()] {
			return nil, false, ErrWorkDenied
		}
		seen[backend.GetUid()] = true
		endpoint, err := edgeRouteBackend(backend)
		if err != nil {
			return nil, false, err
		}
		hasBinding := endpoint.Binding != (work.RouteBackendBinding{})
		if i > 0 && bound != hasBinding {
			return nil, false, ErrWorkDenied
		}
		bound = hasBinding
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, bound, nil
}

// expectedTransition accepts a non-zero transition digest only for a route
// whose backends are bound; an absent digest yields the zero digest.
func expectedTransition(digest []byte, bound bool) (work.Digest, bool) {
	var expected work.Digest
	if len(digest) == 0 {
		return expected, true
	}
	if !bound || len(digest) != len(expected) || work.Digest(digest) == (work.Digest{}) {
		return work.Digest{}, false
	}
	return work.Digest(digest), true
}

func edgeRouteBackend(backend *agentv1.BackendEndpoint) (work.ApprovedEndpoint, error) {
	if backend == nil || backend.Port == 0 || backend.Port > 65535 || backend.ServiceName != "" || backend.PortName != "" {
		return work.ApprovedEndpoint{}, ErrWorkDenied
	}
	id, err := work.ParseID(backend.Uid)
	ip, ipErr := netip.ParseAddr(backend.PrivateAddress)
	if err != nil || id == (work.ID{}) || ipErr != nil || ip.String() != backend.PrivateAddress || !validate.PrivateBackendIP(ip) {
		return work.ApprovedEndpoint{}, ErrWorkDenied
	}
	health, ok := edgeRouteHealth(backend.Health)
	if !ok {
		return work.ApprovedEndpoint{}, ErrWorkDenied
	}
	endpoint := work.ApprovedEndpoint{Host: ip.String(), Port: uint16(backend.Port), Health: health}
	if backend.RevisionId != "" || backend.PlacementId != "" || backend.WorkloadTargetId != "" {
		if !validTransitionID(backend.RevisionId) || !validTransitionID(backend.PlacementId) || !validTransitionID(backend.WorkloadTargetId) {
			return work.ApprovedEndpoint{}, ErrWorkDenied
		}
		revision, _ := work.ParseID(backend.RevisionId)
		placement, _ := work.ParseID(backend.PlacementId)
		target, _ := work.ParseID(backend.WorkloadTargetId)
		endpoint.Binding = work.RouteBackendBinding{ID: id, Revision: revision, Placement: placement, Target: target}
	}
	return endpoint, nil
}

// edgeRouteHealth decodes an optional HTTP or TCP health probe. A nil probe
// yields the zero health check.
func edgeRouteHealth(probe *agentv1.BackendHealth) (work.BackendHealth, bool) {
	var health work.BackendHealth
	if probe == nil {
		return health, true
	}
	if probe.Port > 65535 || probe.HttpSuccessMin > 599 || probe.HttpSuccessMax > 599 {
		return work.BackendHealth{}, false
	}
	switch probe.Kind {
	case agentv1.ProbeKind_PROBE_KIND_HTTP:
		health.Kind = work.ProbeHTTP
	case agentv1.ProbeKind_PROBE_KIND_TCP:
		health.Kind = work.ProbeTCP
	case agentv1.ProbeKind_PROBE_KIND_UNSPECIFIED:
		return work.BackendHealth{}, false
	default:
		return work.BackendHealth{}, false
	}
	health.Path, health.Port = probe.Path, uint16(probe.Port)
	health.SuccessMin, health.SuccessMax = uint16(probe.HttpSuccessMin), uint16(probe.HttpSuccessMax)
	health.Timeout = time.Duration(probe.TimeoutMillis) * time.Millisecond
	health.Interval = time.Duration(probe.IntervalMillis) * time.Millisecond
	health.Weak = probe.Weak
	return health, true
}

func AllowsRouteTransitionInput(envelope *SignedEnvelope, capabilities []string) bool {
	route := envelope.GetInput().GetApplyRoute()
	if route == nil || slices.Contains(capabilities, EdgeRouteBindingCapability) {
		return true
	}
	return len(route.ExpectedRouteTransitionDigest) == 0 && !slices.ContainsFunc(route.Backends, func(endpoint *agentv1.BackendEndpoint) bool {
		return endpoint.GetRevisionId() != "" || endpoint.GetPlacementId() != "" || endpoint.GetWorkloadTargetId() != ""
	})
}
