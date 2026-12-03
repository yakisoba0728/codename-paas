package workcodec

import (
	"net/netip"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const EdgeRouteCapability = "apply-route"

func EdgeRouteRequirement() ActionRequirement {
	return ActionRequirement{Version: "0.3.0", Capability: EdgeRouteCapability}
}

func EdgeHello(installation, org, agent, target work.ID, enrollment, trust uint64) *Hello {
	return &Hello{InstallationId: installation.String(), OrgId: org.String(), AgentId: agent.String(), TargetId: target.String(),
		TargetKind: agentv1.TargetKind_TARGET_KIND_SERVER, Roles: []agentv1.AgentRole{agentv1.AgentRole_AGENT_ROLE_EDGE},
		EnrollmentGeneration: enrollment, TrustGeneration: trust}
}

type EdgeRouteAction struct {
	Intent  runtime.RouteIntent
	Remove  bool
	Profile string
}

func (r EdgeRouteAction) Kind() work.ActionKind            { return work.ActionApplyRoute }
func (r EdgeRouteAction) Resource() work.ResourceRef       { return r.Intent.Resource }
func (r EdgeRouteAction) RouteRemoval() bool               { return r.Remove }
func (r EdgeRouteAction) RouteIntent() runtime.RouteIntent { return r.Intent }

// BindEdgeRoute is called after the outbound session verifies the signed envelope.
func BindEdgeRoute(envelope *SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if envelope == nil || envelope.Role != agentv1.AgentRole_AGENT_ROLE_EDGE ||
		envelope.TargetKind != agentv1.TargetKind_TARGET_KIND_SERVER ||
		envelope.Scope != agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT {
		return runtime.VerifiedEnvelope{}, ErrWorkDenied
	}
	key, agent, resource, err := edgeRouteIDs(envelope)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	action, err := DecodeEdgeRoute(envelope.Input, resource)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	if err := CheckEnvelopeDigests(envelope); err != nil {
		return runtime.VerifiedEnvelope{}, ErrWorkDenied
	}
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: agent}
	return runtime.BindVerifiedEnvelope(key, target, work.TypedAction(action), work.Digest(envelope.WorkDigest))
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

func DecodeEdgeRoute(input *agentv1.WorkInput, resource work.ResourceRef) (EdgeRouteAction, error) {
	route := input.GetApplyRoute()
	if route == nil || !runtime.ValidResource(resource) || route.RouteId != resource.ID.String() ||
		route.Namespace != "" ||
		route.GatewayName != "" || route.GatewayNamespace != "" || route.TlsSecretName != "" ||
		route.Remove != (len(route.Backends) == 0) || len(route.Backends) > 32 {
		return EdgeRouteAction{}, ErrWorkDenied
	}
	var profile string
	switch route.Profile {
	case agentv1.RouteProfile_ROUTE_PROFILE_EDGE:
		profile = "edge"
	case agentv1.RouteProfile_ROUTE_PROFILE_TUNNEL:
		profile = "tunnel"
	case agentv1.RouteProfile_ROUTE_PROFILE_UNSPECIFIED, agentv1.RouteProfile_ROUTE_PROFILE_GATEWAY, agentv1.RouteProfile_ROUTE_PROFILE_INGRESS:
		return EdgeRouteAction{}, ErrWorkDenied
	default:
		return EdgeRouteAction{}, ErrWorkDenied
	}
	group, err := work.ParseID(route.GroupId)
	host, hostErr := validate.DNSName(route.Host)
	if err != nil || group == (work.ID{}) || hostErr != nil || host != route.Host {
		return EdgeRouteAction{}, ErrWorkDenied
	}
	intent := runtime.RouteIntent{Resource: resource, Hostname: runtime.ApprovedHostname(host)}
	for _, backend := range route.Backends {
		endpoint, err := edgeRouteBackend(backend)
		if err != nil {
			return EdgeRouteAction{}, err
		}
		intent.Backends = append(intent.Backends, endpoint)
	}
	return EdgeRouteAction{Intent: intent, Remove: route.Remove, Profile: profile}, nil
}

func edgeRouteBackend(backend *agentv1.BackendEndpoint) (runtime.ApprovedEndpoint, error) {
	if backend == nil || backend.Port == 0 || backend.Port > 65535 || backend.ServiceName != "" {
		return runtime.ApprovedEndpoint{}, ErrWorkDenied
	}
	id, err := work.ParseID(backend.Uid)
	ip, ipErr := netip.ParseAddr(backend.PrivateAddress)
	if err != nil || id == (work.ID{}) || ipErr != nil || ip.String() != backend.PrivateAddress || !validate.PrivateBackendIP(ip) {
		return runtime.ApprovedEndpoint{}, ErrWorkDenied
	}
	var health runtime.BackendHealth
	if probe := backend.Health; probe != nil {
		if probe.Port > 65535 || probe.HttpSuccessMin > 599 || probe.HttpSuccessMax > 599 {
			return runtime.ApprovedEndpoint{}, ErrWorkDenied
		}
		switch probe.Kind {
		case agentv1.ProbeKind_PROBE_KIND_HTTP:
			health.Kind = runtime.ProbeHTTP
		case agentv1.ProbeKind_PROBE_KIND_TCP:
			health.Kind = runtime.ProbeTCP
		case agentv1.ProbeKind_PROBE_KIND_UNSPECIFIED:
			return runtime.ApprovedEndpoint{}, ErrWorkDenied
		default:
			return runtime.ApprovedEndpoint{}, ErrWorkDenied
		}
		health.Path, health.Port = probe.Path, uint16(probe.Port)
		health.SuccessMin, health.SuccessMax = uint16(probe.HttpSuccessMin), uint16(probe.HttpSuccessMax)
		health.Timeout = time.Duration(probe.TimeoutMillis) * time.Millisecond
		health.Interval = time.Duration(probe.IntervalMillis) * time.Millisecond
		health.Weak = probe.Weak
	}
	return runtime.ApprovedEndpoint{Host: ip.String(), Port: uint16(backend.Port), Health: health}, nil
}
