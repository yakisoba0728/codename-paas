package agentwire

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestRuntimeObservationSignatureBindsUplinkAndRouteReadiness(t *testing.T) {
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 4}
	applied := runtime.AppliedResource{Generation: ref.Generation, RevisionID: work.ID{2}, RestartOrdinal: 1,
		WorkDigest: work.Digest{3}, OperationID: work.ID{4}, Step: 1}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := runtime.Observation{
		Ready: true, RevisionID: applied.RevisionID, ObservedAt: time.Unix(100, 0),
		Docker: []runtime.DockerReplica{{
			Resource: ref, RevisionID: applied.RevisionID, RestartOrdinal: 1, Running: true,
			Uplink: netip.MustParseAddrPort("10.2.0.1:33000"),
		}},
		Edge: &runtime.RouteObservation{Resource: ref, ReadyAt: time.Unix(99, 0),
			Backends: []runtime.BackendObservation{{Endpoint: runtime.ApprovedEndpoint{Host: "10.2.0.1", Port: 33000}, Ready: true}}},
	}
	report := RuntimeObservation(ref, seen, applied)
	report.Sequence = 1
	report.ReportProof = &workcodec.ReportProof{SessionId: (work.ID{5}).String(), ReportSequence: 1}
	preimage, err := workcodec.SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(private, preimage)
	for _, mutate := range []func(*workcodec.Observation){
		func(other *workcodec.Observation) { other.Resources[0].PrivateUplink = "10.2.0.1:33001" },
		func(other *workcodec.Observation) { other.Resources[0].PublicReadyAt = nil },
		func(other *workcodec.Observation) { other.Resources[0].ReadyEdgeBackends = nil },
		func(other *workcodec.Observation) { other.Resources[0].RestartOrdinal = new(uint64(2)) },
	} {
		changed := workcodec.Clone(report)
		mutate(changed)
		changedInput, err := workcodec.SigningInput(changed)
		if err != nil {
			t.Fatal(err)
		}
		if ed25519.Verify(public, changedInput, signature) {
			t.Fatal("changed serving evidence retained a valid signature")
		}
	}
}
