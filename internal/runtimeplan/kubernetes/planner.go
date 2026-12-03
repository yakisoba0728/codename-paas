// Package kubernetes plans stateless placements without contacting the cluster.
package kubernetes

import (
	"fmt"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Planner struct{}

var _ runtime.RuntimePlanner = Planner{}

func (Planner) Validate(placement runtime.ResolvedPlacement, capabilities runtime.CapabilitySet) runtime.Diagnostics {
	_, diagnostics := plan(placement, capabilities, nil, runtime.ID{})
	return diagnostics
}

func (Planner) Plan(placement runtime.ResolvedPlacement, observation runtime.Observation) (runtime.RuntimePlan, error) {
	if (observation.Target != (runtime.TargetRef{}) && observation.Target != placement.Target) ||
		(observation.Resource.ID != (runtime.ID{}) && observation.Resource.ID != placement.Resource.ID) {
		return runtime.RuntimePlan{}, errcode.RUN002
	}
	if observation.Resource.Generation > placement.Resource.Generation || observation.Resource.Fence > placement.Resource.Fence {
		return runtime.RuntimePlan{}, errcode.AGENT003
	}
	var capabilities runtime.CapabilitySet
	if observation.Kubernetes != nil {
		capabilities = observation.Kubernetes.Capabilities
	} else if !requiresExclusivePlacement(placement.Kubernetes) {
		return runtime.RuntimePlan{}, fmt.Errorf("%w: %w: target observation required", errcode.RUN002, runtime.ErrObservationOnly)
	}
	var servicePorts []runtime.KubernetesPort
	if observation.Kubernetes != nil {
		servicePorts = observation.Kubernetes.ServicePorts
	}
	result, diagnostics := plan(placement, capabilities, servicePorts, observation.RevisionID)
	if len(diagnostics) == 0 {
		return result, nil
	}
	diagnostic := diagnostics[0]
	switch diagnostic.Code {
	case string(errcode.RUN001):
		return runtime.RuntimePlan{}, fmt.Errorf("%w: %w: %s", errcode.RUN001, runtime.ErrUnsupported, diagnostic.Field)
	case string(errcode.RUN002):
		return runtime.RuntimePlan{}, fmt.Errorf("%w: %w: %s", errcode.RUN002, runtime.ErrObservationOnly, diagnostic.Field)
	default:
		return runtime.RuntimePlan{}, fmt.Errorf("%w: %w: %s", errcode.REQ006, runtime.ErrInvalidPlacement, diagnostic.Field)
	}
}

func plan(placement runtime.ResolvedPlacement, capability runtime.CapabilitySet, servicePorts []runtime.KubernetesPort, activeRevision runtime.ID) (runtime.RuntimePlan, runtime.Diagnostics) {
	settings := placement.Kubernetes
	if requiresExclusivePlacement(settings) {
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "F-PLC-009"}}
	}
	if !placement.ValidRuntimePlacement() {
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "placement"}}
	}
	if diagnostics := capabilityDiagnostics(placement.Target.Kind, capability); len(diagnostics) != 0 {
		return runtime.RuntimePlan{}, diagnostics
	}
	nodeLabels, diagnostics := planNodeLabels(settings.NodeRequirements, capability.KubernetesNodeLabels)
	if len(diagnostics) != 0 {
		return runtime.RuntimePlan{}, diagnostics
	}
	revisionSpec := runtime.KubernetesRevisionSpec{
		Stage: runtime.KubernetesPrepare,
		Ref:   placement.Resource, RevisionID: placement.RevisionID, Repository: settings.Repository,
		Digest: placement.ImageDigest, Replicas: settings.Replicas, Port: settings.Port, Readiness: settings.Readiness, Ports: settings.Ports,
		RequiredNodeLabels: nodeLabels, RestartOrdinal: placement.RestartOrdinal, Environment: settings.Environment,
	}
	if settings.ExpectedActiveRevision != (runtime.ID{}) {
		if !capability.Restart {
			return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "restart"}}
		}
		revisionSpec.Stage = runtime.KubernetesRestart
		revisionSpec.ExpectedActiveRevisionID = settings.ExpectedActiveRevision
	}
	revision, revisionErr := runtime.NewKubernetesRevision(revisionSpec)
	portName, port := routePort(settings)
	hasRoutePort := port != 0
	port = stableServicePort(portName, port, servicePorts)
	route, routeErr := runtime.NewKubernetesRoute(runtime.KubernetesRouteSpec{
		Ref: placement.Resource, RevisionID: placement.RevisionID, Hostname: settings.Hostname,
		Profile: capability.RoutingProfile, Port: port, PortName: portName,
	})
	switch {
	case revisionErr != nil || placement.Target.TargetID == (work.ID{}) || placement.Target.AgentID == (work.ID{}):
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "placement"}}
	case settings.Hostname != "" && !hasRoutePort:
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "route_port"}}
	case settings.Hostname != "" && routeErr != nil:
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "hostname"}}
	case settings.Hostname != "" && !capability.AllowsKubernetesHostname(settings.Hostname):
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN002), Field: "gateway_hostname"}}
	}
	actions := []work.TypedAction{revision}
	if revisionSpec.Stage == runtime.KubernetesRestart {
		return runtime.RuntimePlan{Resource: placement.Resource, Target: placement.Target, Actions: actions}, nil
	}
	if settings.Port != 0 || len(settings.Ports) != 0 {
		revisionSpec.Stage = runtime.KubernetesShift
		revisionSpec.ExpectedActiveRevisionID = activeRevision
		shift, err := runtime.NewKubernetesRevision(revisionSpec)
		if err != nil {
			return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "placement"}}
		}
		actions = append(actions, shift)
	}
	if settings.Hostname != "" {
		actions = append(actions, route)
	}
	return runtime.RuntimePlan{Resource: placement.Resource, Target: placement.Target, Actions: actions}, nil
}

func capabilityDiagnostics(kind work.RuntimeKind, capability runtime.CapabilitySet) runtime.Diagnostics {
	switch {
	case capability.Unsupported || capability.Runtime != work.RuntimeKubernetes || kind != work.RuntimeKubernetes:
		return runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "runtime"}}
	case capability.RoutingProfile != runtime.ProfileGateway && capability.RoutingProfile != runtime.ProfileIngress:
		return runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "routing_profile"}}
	case len(capability.Diagnostics) > 0:
		return runtime.Diagnostics{{Code: string(errcode.RUN002), Field: capability.Diagnostics[0].Field}}
	}
	return nil
}

func requiresExclusivePlacement(settings *runtime.KubernetesPlacement) bool {
	return settings != nil && (settings.FixedNode != "" || settings.ExclusiveVolume || settings.SingleWriter)
}

func routePort(settings *runtime.KubernetesPlacement) (string, uint16) {
	portName, port := settings.RoutePort, settings.Port
	if portName == "" {
		portName = "http"
	}
	for _, named := range settings.Ports {
		if named.Name == portName {
			port = named.Port
			break
		}
	}
	return portName, port
}

func stableServicePort(name string, fallback uint16, ports []runtime.KubernetesPort) uint16 {
	for _, port := range ports {
		if port.Name == name {
			return port.Port
		}
	}
	return fallback
}

func planNodeLabels(requirements []runtime.KubernetesNodeRequirement, nodes []map[string]string) ([]runtime.KubernetesNodeLabel, runtime.Diagnostics) {
	if len(requirements) == 0 {
		return nil, nil
	}
	labels := make([]runtime.KubernetesNodeLabel, 0, len(requirements))
	for _, require := range requirements {
		if require.Operator != runtime.KubernetesNodeEquals {
			return nil, runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "node_label_operator"}}
		}
		labels = append(labels, runtime.KubernetesNodeLabel{Key: require.Key, Value: require.Value})
	}
	if !slices.ContainsFunc(nodes, func(node map[string]string) bool { return matchesNodeLabels(node, labels) }) {
		return nil, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "required_node_labels"}}
	}
	slices.SortFunc(labels, func(a, b runtime.KubernetesNodeLabel) int { return strings.Compare(a.Key, b.Key) })
	return labels, nil
}

func matchesNodeLabels(node map[string]string, labels []runtime.KubernetesNodeLabel) bool {
	for _, label := range labels {
		if value, found := node[label.Key]; !found || value != label.Value {
			return false
		}
	}
	return true
}
