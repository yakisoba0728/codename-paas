package agentwire

import (
	"crypto/ed25519"
	"fmt"
	"slices"
	"testing"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestRouteTransitionObservationBindsEveryBackend(t *testing.T) {
	now := time.Unix(1000, 0)
	report := resourceObservationFixture(now)
	item := report.Resources[0]
	item.RouteGeneration, item.RevisionId = new(item.ResourceGeneration), ""
	item.AppliedOperationId, item.AppliedStep, item.AppliedWorkDigest = "", nil, nil
	item.ReadyEdgeBackends = []string{"10.2.0.1:33000"}
	evidence := &agentv1.RouteTransitionEvidence{RouteId: item.ResourceId, GroupId: (work.ID{10}).String(),
		RouteGeneration: item.ResourceGeneration, Hostname: "app.example.test"}
	for i := range 32 {
		evidence.Backends = append(evidence.Backends, &agentv1.RouteTransitionBackend{
			BackendId: (work.ID{byte(i + 1)}).String(), PrivateAddress: fmt.Sprintf("10.2.0.%d", i+1), Port: 33000,
			RevisionId: (work.ID{11}).String(), PlacementId: (work.ID{12}).String(), WorkloadTargetId: (work.ID{13}).String(),
		})
	}
	item.RouteTransitionEvidence = evidence
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	input, err := SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.ReportProof.Signature = ed25519.Sign(private, input)
	frame, err := ResourceObservationFrame(report)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := ReadResourceObservationFrame(frame)
	decoded := new(Observation)
	if !ok || Decode(raw, decoded) != nil {
		t.Fatal("a full 32-backend report did not fit the wire frame")
	}
	if _, err := VerifiedReportInput(decoded, public); err != nil {
		t.Fatal(err)
	}
	got, err := ParseResourceObservation(decoded, now)
	if err != nil || got.Route != nil || got.RouteTransition == nil || got.RouteTransition.Group != (work.ID{10}) {
		t.Fatalf("report without an applied journal entry: parsed=%+v err=%v", got, err)
	}

	reordered := workcodec.Clone(report)
	slices.Reverse(reordered.Resources[0].RouteTransitionEvidence.Backends)
	reordered.Resources[0].ReadyEdgeBackends = nil
	stable, err := ParseResourceObservation(reordered, now)
	if err != nil || stable.RouteTransition == nil || stable.RouteTransition.Digest != got.RouteTransition.Digest {
		t.Fatalf("route digest changed on readiness or order: parsed=%+v err=%v", stable, err)
	}

	for name, mutate := range map[string]func(*agentv1.ResourceObservation){
		"group": func(item *agentv1.ResourceObservation) { item.RouteTransitionEvidence.GroupId = (work.ID{14}).String() },
		"revision": func(item *agentv1.ResourceObservation) {
			item.RouteTransitionEvidence.Backends[31].RevisionId = (work.ID{15}).String()
		},
		"set": func(item *agentv1.ResourceObservation) {
			item.RouteTransitionEvidence.Backends = item.RouteTransitionEvidence.Backends[:31]
		},
	} {
		changed := workcodec.Clone(report)
		mutate(changed.Resources[0])
		reparsed, err := ParseResourceObservation(changed, now)
		if err != nil || reparsed.RouteTransition == nil || reparsed.RouteTransition.Digest == got.RouteTransition.Digest {
			t.Errorf("%s did not change the route digest: %v", name, err)
		}
		if _, err := VerifiedReportInput(changed, public); err == nil {
			t.Errorf("%s retained the original observation signature", name)
		}
	}

	for name, mutate := range map[string]func(*agentv1.ResourceObservation){
		"route":      func(item *agentv1.ResourceObservation) { item.RouteTransitionEvidence.RouteId = (work.ID{16}).String() },
		"generation": func(item *agentv1.ResourceObservation) { item.RouteTransitionEvidence.RouteGeneration++ },
		"readiness":  func(item *agentv1.ResourceObservation) { item.ReadyEdgeBackends = []string{"10.2.0.33:33000"} },
		"endpoint": func(item *agentv1.ResourceObservation) {
			item.RouteTransitionEvidence.Backends[31].PrivateAddress = evidence.Backends[0].PrivateAddress
		},
		"backend": func(item *agentv1.ResourceObservation) {
			item.RouteTransitionEvidence.Backends[31].BackendId = evidence.Backends[0].BackendId
		},
	} {
		changed := workcodec.Clone(report)
		mutate(changed.Resources[0])
		if _, err := ParseResourceObservation(changed, now); err == nil {
			t.Errorf("%s: invalid route evidence accepted", name)
		}
	}
}
