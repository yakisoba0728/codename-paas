package workcodec

import (
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestEdgeRouteBindingRequiresAllBackendFieldsAndCapability(t *testing.T) {
	ref := work.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	digest := work.Digest{8}
	route := &agentv1.ApplyRoute{RouteId: ref.ID.String(), GroupId: (work.ID{2}).String(),
		Host: "app.example.test", Profile: agentv1.RouteProfile_ROUTE_PROFILE_EDGE, ExpectedRouteTransitionDigest: digest[:],
		Backends: []*agentv1.BackendEndpoint{{Uid: (work.ID{3}).String(), PrivateAddress: "10.2.0.1", Port: 33000,
			RevisionId: (work.ID{4}).String(), PlacementId: (work.ID{5}).String(), WorkloadTargetId: (work.ID{6}).String()}}}
	input := &WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: route}}
	envelope := &SignedEnvelope{Input: input}
	result, err := DecodeEdgeRoute(input, ref)
	if err != nil || result.ExpectedTransition != digest || result.Intent.Group != (work.ID{2}) ||
		result.Intent.Backends[0].Binding.Revision != (work.ID{4}) {
		t.Fatalf("bound route did not round-trip: %+v, %v", result, err)
	}
	if AllowsRouteTransitionInput(envelope, []string{EdgeRouteCapability}) ||
		!AllowsRouteTransitionInput(envelope, []string{EdgeRouteCapability, EdgeRouteBindingCapability}) {
		t.Fatal("a bound route was not restricted to supporting sessions")
	}
	for name, remove := range map[string]func(*agentv1.BackendEndpoint){
		"revision":  func(b *agentv1.BackendEndpoint) { b.RevisionId = "" },
		"placement": func(b *agentv1.BackendEndpoint) { b.PlacementId = "" },
		"target":    func(b *agentv1.BackendEndpoint) { b.WorkloadTargetId = "" },
	} {
		incomplete := Clone(input)
		remove(incomplete.GetApplyRoute().GetBackends()[0])
		if _, err := DecodeEdgeRoute(incomplete, ref); err == nil {
			t.Errorf("accepted a route with its backend %s missing", name)
		}
	}
}
