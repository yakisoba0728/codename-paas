// Package kubernetes plans stateless placements without contacting the cluster.
package kubernetes

import (
	"fmt"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Planner struct{}

var _ runtime.RuntimePlanner = Planner{}

func (Planner) Validate(placement runtime.ResolvedPlacement, capabilities runtime.CapabilitySet) runtime.Diagnostics {
	_, diagnostics := plan(placement, capabilities)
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
	result, diagnostics := plan(placement, capabilities)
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

func plan(placement runtime.ResolvedPlacement, capability runtime.CapabilitySet) (runtime.RuntimePlan, runtime.Diagnostics) {
	settings := placement.Kubernetes
	if requiresExclusivePlacement(settings) {
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "F-PLC-009"}}
	}
	if !placement.ValidRuntimePlacement() {
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "placement"}}
	}
	revision := runtime.KubernetesRevision{
		Ref: placement.Resource, RevisionID: placement.RevisionID, Repository: settings.Repository,
		Digest: placement.ImageDigest, Replicas: settings.Replicas, Port: settings.Port, Readiness: settings.Readiness,
	}
	route := runtime.KubernetesRoute{
		Ref: placement.Resource, Hostname: settings.Hostname, Profile: capability.RoutingProfile, Port: settings.Port,
	}
	switch {
	case capability.Unsupported || capability.Runtime != work.RuntimeKubernetes || placement.Target.Kind != work.RuntimeKubernetes:
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "runtime"}}
	case capability.RoutingProfile != runtime.ProfileGateway && capability.RoutingProfile != runtime.ProfileIngress:
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "routing_profile"}}
	case len(capability.Diagnostics) > 0:
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN002), Field: capability.Diagnostics[0].Field}}
	case !revision.Valid() || placement.Target.TargetID == (work.ID{}) || placement.Target.AgentID == (work.ID{}):
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "placement"}}
	case !route.Valid():
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.REQ006), Field: "hostname"}}
	case !capability.AllowsKubernetesHostname(route.Hostname):
		return runtime.RuntimePlan{}, runtime.Diagnostics{{Code: string(errcode.RUN002), Field: "gateway_hostname"}}
	}
	return runtime.RuntimePlan{
		Resource: placement.Resource, Target: placement.Target, Actions: []work.TypedAction{revision, route},
	}, nil
}

func requiresExclusivePlacement(settings *runtime.KubernetesPlacement) bool {
	return settings != nil && (settings.FixedNode != "" || settings.ExclusiveVolume || settings.SingleWriter)
}
