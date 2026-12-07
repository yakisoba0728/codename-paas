package agentwire

import (
	"crypto/ed25519"
	"net/netip"
	"strings"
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

func TestWorkloadEvidenceRejectsStaleOrChangedProof(t *testing.T) {
	now := time.Unix(1000, 0)
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	applied := runtime.AppliedResource{Generation: ref.Generation, RevisionID: work.ID{4},
		WorkDigest: work.Digest{5}, OperationID: work.ID{6}, Step: 1, RestartOrdinal: 2}
	report := RuntimeObservation(ref, runtime.Observation{
		Ready: true, RevisionID: applied.RevisionID, ObservedAt: now, Conditions: []work.ResourceCondition{work.ResourceReady},
		Docker: []runtime.DockerReplica{{Resource: ref, RevisionID: applied.RevisionID,
			RestartOrdinal: applied.RestartOrdinal, ImageDigest: work.Digest{7}, Running: true}},
	}, applied)
	report.Sequence = 3
	report.ReportProof = &workcodec.ReportProof{AgentId: (work.ID{8}).String(), SessionId: (work.ID{9}).String(),
		ReportSequence: report.Sequence, JournalCounter: 2}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	input, err := SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.ReportProof.Signature = ed25519.Sign(private, input)
	if _, err := VerifiedReportInput(report, public); err != nil {
		t.Fatal(err)
	}
	got, err := ParseWorkloadEvidence(report, now)
	if err != nil || got.RestartOrdinal != applied.RestartOrdinal || got.Operation != applied.OperationID ||
		got.WorkDigest != applied.WorkDigest || got.Generation != ref.Generation {
		t.Fatalf("parsed=%+v err=%v", got, err)
	}
	if _, err := ParseWorkloadEvidence(report, now.Add(31*time.Second)); err == nil {
		t.Fatal("accepted stale readiness")
	}
	for _, update := range []func(*workcodec.Observation){
		func(report *workcodec.Observation) { report.Resources[0].AppliedWorkDigest[0]++ },
		func(report *workcodec.Observation) { report.Resources[0].RestartOrdinal = new(uint64(3)) },
		func(report *workcodec.Observation) { report.Resources[0].AppliedOperationId = (work.ID{10}).String() },
	} {
		changed := workcodec.Clone(report)
		update(changed)
		if _, err := VerifiedReportInput(changed, public); err == nil {
			t.Fatal("accepted modified readiness evidence")
		}
	}
}

// A Docker candidate that runs but fails its probe reports Ready=false. The CP
// keeps that signed report as evidence of the app's health failure, so it is
// parsed like a ready one. A report that contradicts its own condition, a
// missing workload or a report without a restart ordinal stays refused.
func TestWorkloadEvidenceAcceptsAnUnreadyDockerCandidate(t *testing.T) {
	now := time.Unix(1000, 0)
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	applied := runtime.AppliedResource{Generation: ref.Generation, RevisionID: work.ID{4},
		WorkDigest: work.Digest{5}, OperationID: work.ID{6}, Step: 1, RestartOrdinal: 2}
	candidate := runtime.DockerReplica{Resource: ref, RevisionID: applied.RevisionID, RestartOrdinal: applied.RestartOrdinal,
		ImageDigest: work.Digest{7}, SpecDigest: work.Digest{8}, Running: true, InstanceID: strings.Repeat("ab", 32),
		PlacementID: work.ID{9}, Slot: 1, Uplink: netip.MustParseAddrPort("10.2.0.1:33000")}
	serving := candidate
	serving.RevisionID, serving.RestartOrdinal, serving.InstanceID = work.ID{11}, 0, strings.Repeat("cd", 32)
	parse := func(seen runtime.Observation, change func(*workcodec.Observation)) (runtime.WorkloadEvidence, error) {
		t.Helper()
		report := RuntimeObservation(ref, seen, applied)
		report.Sequence = 3
		report.ReportProof = &workcodec.ReportProof{AgentId: (work.ID{12}).String(), SessionId: (work.ID{13}).String(),
			ReportSequence: report.Sequence, JournalCounter: 2}
		if change != nil {
			change(report)
		}
		return ParseWorkloadEvidence(report, now)
	}
	unready := runtime.Observation{RevisionID: applied.RevisionID, ObservedAt: now, Docker: []runtime.DockerReplica{candidate}}
	got, err := parse(unready, nil)
	if err != nil || got.Ready || got.Revision != applied.RevisionID || got.RestartOrdinal != applied.RestartOrdinal ||
		got.Operation != applied.OperationID {
		t.Fatalf("an unready candidate report was not kept: %+v %v", got, err)
	}
	withServing := unready
	withServing.Docker = []runtime.DockerReplica{candidate, serving}
	if got, err := parse(withServing, nil); err != nil || got.Ready {
		t.Fatalf("an unready candidate beside the serving instance was not kept: %+v %v", got, err)
	}
	stopped := unready
	stopped.Docker = []runtime.DockerReplica{serving}
	if _, err := parse(stopped, nil); err == nil {
		t.Fatal("accepted a report without the candidate instance")
	}
	for name, change := range map[string]func(*workcodec.Observation){
		"ready condition":    func(r *workcodec.Observation) { r.Resources[0].Conditions = append(r.Resources[0].Conditions, 1) },
		"missing":            func(r *workcodec.Observation) { r.Resources[0].Conditions = append(r.Resources[0].Conditions, 3) },
		"no restart ordinal": func(r *workcodec.Observation) { r.Resources[0].RestartOrdinal = nil },
	} {
		if _, err := parse(unready, change); err == nil {
			t.Errorf("accepted an unready report with %s", name)
		}
	}
	oom := func(r *workcodec.Observation) { r.Resources[0].OomKilled = true }
	if _, err := parse(unready, oom); err != nil {
		t.Fatalf("an unready candidate killed for memory was refused: %v", err)
	}
	ready := unready
	ready.Ready, ready.Conditions = true, []work.ResourceCondition{work.ResourceReady}
	if _, err := parse(ready, oom); err == nil {
		t.Fatal("accepted a ready report of a workload killed for memory")
	}
}
