package executor

import (
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestEdgeAllowsApprovedHostAfterUplinkPortChange(t *testing.T) {
	binder := EdgeRouteBinder{PeerRanges: []runtime.EdgePeerRange{{Address: netip.MustParseAddr("10.2.0.1"), First: 34861, Last: 34870}}}
	resource := (work.ID{4}).String()
	wire := &workcodec.SignedEnvelope{
		ResourceId: resource, ResourceGeneration: 1, ResourceFence: 1,
		Input: &workcodec.WorkInput{Action: &workcodec.EdgeRouteInput{ApplyRoute: &workcodec.ApplyRoute{
			RouteId: resource, Host: "app.example.test", Profile: workcodec.EdgeProfile,
			Backends: []*workcodec.BackendEndpoint{{PrivateAddress: "10.2.0.1", Port: 34862}},
		}}},
	}
	if _, err := binder.route(wire); err != nil {
		t.Fatalf("renewed uplink denied: %v", err)
	}
	endpoint := wire.Input.GetApplyRoute().Backends[0]
	endpoint.Port = 34871
	if _, err := binder.route(wire); err == nil {
		t.Fatal("port outside the approved range was allowed")
	}
	endpoint.Port, endpoint.PrivateAddress = 34862, "10.2.0.2"
	if _, err := binder.route(wire); err == nil {
		t.Fatal("unapproved host was allowed")
	}
}
