package executor

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestEdgeAllowsApprovedHostAfterUplinkPortChange(t *testing.T) {
	binder := EdgeRouteBinder{PeerRanges: []runtime.EdgePeerRange{{Address: netip.MustParseAddr("10.2.0.1"), First: 34861, Last: 34870}}}
	backend := bytes.Join([][]byte{wireBytes(2, []byte("10.2.0.1")), wireNumber(3, 34862)}, nil)
	route := bytes.Join([][]byte{
		wireBytes(1, []byte(runtimeFixtureResource.String())), wireBytes(3, []byte("app.example.test")),
		wireNumber(4, uint64(workcodec.EdgeProfile)), wireBytes(6, backend),
	}, nil)
	wire, _, _ := runtimeEnvelope(t, 5, route)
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
