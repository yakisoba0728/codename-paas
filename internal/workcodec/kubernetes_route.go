package workcodec

import (
	"regexp"
	"strings"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

// KubernetesRoute is a verified Gateway profile ApplyRoute for a cluster
// connector. The route resource owns one HTTPRoute; the backend is the stable
// Service of Placement and its port is resolved by name on the node.
type KubernetesRoute struct {
	Resource         work.ResourceRef
	Group, Placement work.ID
	Hostname         string
	PortName         string
	Remove           bool
	Namespace        string
	GatewayName      string
	GatewayNamespace string
	GatewayListener  string
}

// DecodeKubernetesRoute accepts only the Gateway profile shape signed for a
// cluster connector: fields 7, 8, 9 and 12 are set, 10 and 11 are empty and a
// non-removal route has exactly one backend carrying only uid and port_name.
func DecodeKubernetesRoute(input *agentv1.WorkInput, resource work.ResourceRef) (KubernetesRoute, error) {
	route := input.GetApplyRoute()
	if route == nil || !work.ValidResource(resource) || route.RouteId != resource.ID.String() ||
		route.Profile != agentv1.RouteProfile_ROUTE_PROFILE_GATEWAY ||
		route.TlsSecretName != "" || len(route.ExpectedRouteTransitionDigest) != 0 ||
		!dnsLabel(route.Namespace) || !dnsSubdomain(route.GatewayName) || !dnsLabel(route.GatewayNamespace) ||
		!dnsSubdomain(route.GatewayListener) || route.Remove != (len(route.Backends) == 0) || len(route.Backends) > 1 {
		return KubernetesRoute{}, ErrWorkDenied
	}
	group, err := work.ParseID(route.GroupId)
	host, hostErr := validate.DNSName(route.Host)
	if err != nil || group == (work.ID{}) || hostErr != nil || host != route.Host {
		return KubernetesRoute{}, ErrWorkDenied
	}
	decoded := KubernetesRoute{
		Resource: resource, Group: group, Hostname: host, Remove: route.Remove,
		Namespace: route.Namespace, GatewayName: route.GatewayName, GatewayNamespace: route.GatewayNamespace,
		GatewayListener: route.GatewayListener,
	}
	if route.Remove {
		return decoded, nil
	}
	backend := route.Backends[0]
	placement, err := work.ParseID(backend.GetUid())
	if err != nil || placement == (work.ID{}) || placement.String() != backend.GetUid() || !portName.MatchString(backend.GetPortName()) ||
		strings.Contains(backend.GetPortName(), "--") || backend.GetPort() != 0 || backend.GetPrivateAddress() != "" ||
		backend.GetServiceName() != "" || backend.GetHealth() != nil || backend.GetRevisionId() != "" ||
		backend.GetPlacementId() != "" || backend.GetWorkloadTargetId() != "" {
		return KubernetesRoute{}, ErrWorkDenied
	}
	decoded.Placement, decoded.PortName = placement, backend.GetPortName()
	return decoded, nil
}

var (
	label    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	portName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,13}[a-z0-9])?$`)
)

// dnsLabel and dnsSubdomain follow the Kubernetes RFC 1123 name rules.
func dnsLabel(value string) bool {
	return len(value) <= 63 && label.MatchString(value)
}

func dnsSubdomain(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for part := range strings.SplitSeq(value, ".") {
		if !dnsLabel(part) {
			return false
		}
	}
	return true
}

// CheckKubernetesRouteEnvelope validates the signed shape of a cluster
// connector route before relay or binding. The node binder also compares the
// signed Gateway values with its approved configuration.
func CheckKubernetesRouteEnvelope(envelope *SignedEnvelope) (work.WorkKey, work.ID, KubernetesRoute, error) {
	if envelope == nil || envelope.Role != ClusterConnector || envelope.TargetKind != ClusterTarget ||
		envelope.Scope != agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT {
		return work.WorkKey{}, work.ID{}, KubernetesRoute{}, ErrWorkDenied
	}
	key, agent, resource, err := edgeRouteIDs(envelope)
	if err != nil {
		return work.WorkKey{}, work.ID{}, KubernetesRoute{}, err
	}
	route, err := DecodeKubernetesRoute(envelope.Input, resource)
	if err != nil {
		return work.WorkKey{}, work.ID{}, KubernetesRoute{}, err
	}
	if err := CheckEnvelopeDigests(envelope); err != nil {
		return work.WorkKey{}, work.ID{}, KubernetesRoute{}, ErrWorkDenied
	}
	return key, agent, route, nil
}

// KubernetesGatewayRouteRequirement gates connector ApplyRoute on the agreed
// kubernetes-gateway-route capability.
func KubernetesGatewayRouteRequirement() ActionRequirement {
	return ActionRequirement{Version: "0.1.0", Capability: KubernetesGatewayRouteCapability}
}
