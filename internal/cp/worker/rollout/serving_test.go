package rollout

import (
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestConfirmDockerServingRequiresMatchingWorkloadAndFreshRoute(t *testing.T) {
	at := time.Unix(100, 0)
	expected := runtime.ResolvedPlacement{
		Target:     work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}},
		Resource:   work.ResourceRef{ID: work.ID{2}, Generation: 3, Fence: 3},
		RevisionID: work.ID{3}, ImageDigest: work.Digest{4}, Docker: &runtime.DockerPlacement{},
	}
	routeRef := work.ResourceRef{ID: work.ID{5}, Generation: 6, Fence: 6}
	for _, tc := range []struct {
		name   string
		change func(*runtime.Observation, *runtime.RouteObservation)
	}{
		{name: "matching"},
		{name: "old route", change: func(_ *runtime.Observation, r *runtime.RouteObservation) { r.Resource.Generation-- }},
		{name: "old probe", change: func(_ *runtime.Observation, r *runtime.RouteObservation) { r.ReadyAt = at.Add(-time.Second) }},
		{name: "unhealthy uplink", change: func(_ *runtime.Observation, r *runtime.RouteObservation) { r.Backends[0].Ready = false }},
		{name: "wrong uplink", change: func(_ *runtime.Observation, r *runtime.RouteObservation) { r.Backends[0].Endpoint.Port++ }},
		{name: "wrong revision", change: func(o *runtime.Observation, _ *runtime.RouteObservation) { o.Applied.RevisionID = work.ID{7} }},
		{name: "wrong image", change: func(o *runtime.Observation, _ *runtime.RouteObservation) { o.Docker[0].ImageDigest = work.Digest{8} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := runtime.Observation{
				Target: expected.Target, Resource: expected.Resource,
				Applied: runtime.AppliedResource{Generation: expected.Resource.Generation, RevisionID: expected.RevisionID},
				Docker: []runtime.DockerReplica{{RevisionID: expected.RevisionID, ImageDigest: expected.ImageDigest,
					Running: true, Uplink: netip.MustParseAddrPort("10.1.2.3:10000")}},
			}
			route := runtime.RouteObservation{Resource: routeRef, ReadyAt: at, Backends: []runtime.BackendObservation{{
				Ready: true, Endpoint: runtime.ApprovedEndpoint{Host: "10.1.2.3", Port: 10000},
			}}}
			if tc.change != nil {
				tc.change(&node, &route)
			}
			if got := ConfirmDockerServing(expected, routeRef, at, node, route); got != (tc.change == nil) {
				t.Fatalf("serving = %t", got)
			}
		})
	}
}
