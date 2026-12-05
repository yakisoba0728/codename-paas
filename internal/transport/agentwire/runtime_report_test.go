package agentwire

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func resourceObservationFixture(at time.Time) *Observation {
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	report := RuntimeObservation(ref, runtime.Observation{Ready: true, RevisionID: work.ID{4}, ObservedAt: at,
		Conditions: []work.ResourceCondition{work.ResourceReady}},
		runtime.AppliedResource{Generation: ref.Generation, RevisionID: work.ID{4}, WorkDigest: work.Digest{5}, OperationID: work.ID{6}, Step: 1})
	report.Sequence = 7
	report.ReportProof = &workcodec.ReportProof{AgentId: (work.ID{8}).String(), SessionId: (work.ID{9}).String(),
		KeyId: "key", SessionChallenge: make([]byte, 32), ReportSequence: 7, JournalCounter: 2}
	return report
}

func TestResourceObservationParsesOnlyOneBoundFreshResource(t *testing.T) {
	now := time.Unix(1000, 0)
	got, err := ParseResourceObservation(resourceObservationFixture(now), now)
	want := runtime.ResourceReport{Agent: work.ID{8}, Session: work.ID{9}, Resource: work.ID{1}, Revision: work.ID{4},
		Generation: 2, Sequence: 7, Counter: 2, ObservedAt: now.UTC()}
	if err != nil || got != want {
		t.Fatalf("parsed = %+v, err = %v, want %+v", got, err, want)
	}
	missing := resourceObservationFixture(now)
	missing.Resources[0].RevisionId = ""
	if got, err := ParseResourceObservation(missing, now); err != nil || got.Revision != (work.ID{}) {
		t.Fatalf("report without a revision: parsed = %+v, err = %v", got, err)
	}
	for name, change := range map[string]func(*Observation){
		"inventory": func(r *Observation) {
			r.KubernetesInventory = InventoryObservation(&Hello{}, now, nil).KubernetesInventory
		},
		"no resource":        func(r *Observation) { r.Resources = nil },
		"two resources":      func(r *Observation) { r.Resources = append(r.Resources, r.Resources[0]) },
		"capabilities":       func(r *Observation) { r.Capabilities = []string{"extra"} },
		"no time":            func(r *Observation) { r.ObservedAt = nil },
		"no proof":           func(r *Observation) { r.ReportProof = nil },
		"zero sequence":      func(r *Observation) { r.Sequence, r.ReportProof.ReportSequence = 0, 0 },
		"sequence mismatch":  func(r *Observation) { r.Sequence++ },
		"zero counter":       func(r *Observation) { r.ReportProof.JournalCounter = 0 },
		"counter overflow":   func(r *Observation) { r.ReportProof.JournalCounter = 1 << 63 },
		"zero generation":    func(r *Observation) { r.Resources[0].ResourceGeneration, r.ObservedGeneration = 0, 0 },
		"generation differs": func(r *Observation) { r.ObservedGeneration++ },
		"agent":              func(r *Observation) { r.ReportProof.AgentId = "" },
		"session":            func(r *Observation) { r.ReportProof.SessionId = (work.ID{}).String() },
		"resource":           func(r *Observation) { r.Resources[0].ResourceId = "resource" },
		"zero revision":      func(r *Observation) { r.Resources[0].RevisionId = (work.ID{}).String() },
		"bad revision":       func(r *Observation) { r.Resources[0].RevisionId = "revision" },
	} {
		report := resourceObservationFixture(now)
		change(report)
		if got, err := ParseResourceObservation(report, now); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: parsed = %+v, err = %v, want a frame error", name, got, err)
		}
	}
	for _, offset := range []time.Duration{11 * time.Second, -runtime.KubernetesInventoryMaxAge - time.Second} {
		report := resourceObservationFixture(now.Add(offset))
		if _, err := ParseResourceObservation(report, now); !errors.Is(err, ErrReportTime) {
			t.Errorf("observed %v from now: err = %v, want a time error", offset, err)
		}
	}
	for _, offset := range []time.Duration{10 * time.Second, -runtime.KubernetesInventoryMaxAge} {
		if _, err := ParseResourceObservation(resourceObservationFixture(now.Add(offset)), now); err != nil {
			t.Errorf("observed %v from now: err = %v", offset, err)
		}
	}
}

func TestRouteObservationBindsTheAppliedWork(t *testing.T) {
	now := time.Unix(1000, 0)
	report := resourceObservationFixture(now)
	item := report.Resources[0]
	item.RouteGeneration = new(item.ResourceGeneration)
	item.RevisionId = ""
	seen, err := ParseResourceObservation(report, now)
	want := runtime.AppliedResource{OperationID: work.ID{6}, Step: 1, Generation: 2, WorkDigest: work.Digest{5}}
	if err != nil || seen.Route == nil || *seen.Route != want {
		t.Fatalf("applied route = %+v, err = %v, want %+v", seen.Route, err, want)
	}
	for name, mutate := range map[string]func(*Observation){
		"generation": func(r *Observation) { *r.Resources[0].RouteGeneration++ },
		"operation":  func(r *Observation) { r.Resources[0].AppliedOperationId = "" },
		"step":       func(r *Observation) { r.Resources[0].AppliedStep = nil },
		"digest":     func(r *Observation) { r.Resources[0].AppliedWorkDigest = make([]byte, 32) },
	} {
		bad := workcodec.Clone(report)
		mutate(bad)
		if _, err := ParseResourceObservation(bad, now); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: malformed route report accepted: %v", name, err)
		}
	}
}

func TestResourceObservationFrameIsDistinctAndBounded(t *testing.T) {
	report := resourceObservationFixture(time.Unix(1000, 0))
	frame, err := ResourceObservationFrame(report)
	if err != nil {
		t.Fatal(err)
	}
	payload, ok := ReadResourceObservationFrame(frame)
	decoded := new(Observation)
	if !ok || Decode(payload, decoded) != nil || !workcodec.Equal(decoded, report) {
		t.Fatalf("frame did not round-trip: recognized = %v", ok)
	}
	if _, ok := ReadWorkloadEvidenceFrame(frame); ok {
		t.Fatal("resource observation was read as workload evidence")
	}
	evidence, err := WorkloadEvidenceFrame(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadResourceObservationFrame(evidence); ok || bytes.Equal(evidence, frame) {
		t.Fatal("workload evidence was read as a resource observation")
	}
	if serial, _, inventory := ReadInventoryInboxFrame(frame); !inventory || serial != nil {
		t.Fatal("an unhandled resource observation must stay a rejected inventory frame")
	}
	if payload, ok := ReadResourceObservationFrame(append(frame, make([]byte, runtimeReportMax)...)); !ok || payload != nil {
		t.Fatal("oversized frame returned a payload")
	}
	report.Resources[0].PrivateUplink = string(make([]byte, runtimeReportMax))
	if _, err := ResourceObservationFrame(report); err == nil {
		t.Fatal("framed an oversized report")
	}
}

func TestResourceObservationDigestFollowsStateNotSession(t *testing.T) {
	report := resourceObservationFixture(time.Unix(1000, 0))
	want, err := ResourceObservationDigest(report)
	if err != nil {
		t.Fatal(err)
	}
	later := resourceObservationFixture(time.Unix(2000, 0))
	later.Sequence, later.ReportProof = 99, &workcodec.ReportProof{SessionId: (work.ID{10}).String(), ReportSequence: 99, JournalCounter: 5}
	if got, err := ResourceObservationDigest(later); err != nil || got != want {
		t.Fatalf("digest changed with session or time: err = %v", err)
	}
	for name, change := range map[string]func(*Observation){
		"revision":   func(r *Observation) { r.Resources[0].RevisionId = (work.ID{11}).String() },
		"readiness":  func(r *Observation) { r.Resources[0].Ready = false },
		"conditions": func(r *Observation) { r.Resources[0].Conditions = nil },
		"generation": func(r *Observation) { r.ObservedGeneration++ },
	} {
		changed := resourceObservationFixture(time.Unix(1000, 0))
		change(changed)
		if got, err := ResourceObservationDigest(changed); err != nil || got == want {
			t.Errorf("%s: digest unchanged, err = %v", name, err)
		}
	}
}

func TestVerifiedReportInputRequiresTheNodeKey(t *testing.T) {
	report := resourceObservationFixture(time.Unix(1000, 0))
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	input, err := SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.ReportProof.Signature = ed25519.Sign(private, input)
	if got, err := VerifiedReportInput(report, public); err != nil || !bytes.Equal(got, input) {
		t.Fatalf("signed report: err = %v", err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := workcodec.Clone(report)
	changed.Resources[0].RevisionId = (work.ID{11}).String()
	for name, check := range map[string]func() ([]byte, error){
		"other key":      func() ([]byte, error) { return VerifiedReportInput(report, other) },
		"short key":      func() ([]byte, error) { return VerifiedReportInput(report, public[:16]) },
		"changed report": func() ([]byte, error) { return VerifiedReportInput(changed, public) },
	} {
		if got, err := check(); err == nil || got != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// R-KR6: a route report whose public probe passed carries its ready time.
func TestRouteObservationReportsPublicReady(t *testing.T) {
	now := time.Unix(1000, 0)
	report := resourceObservationFixture(now)
	item := report.Resources[0]
	item.RouteGeneration, item.RevisionId = new(item.ResourceGeneration), ""
	if seen, err := ParseResourceObservation(report, now); err != nil || seen.RouteReady {
		t.Fatalf("route without a probe: ready = %t, err = %v", seen.RouteReady, err)
	}
	item.PublicReadyAt = timestamppb.New(now)
	if seen, err := ParseResourceObservation(report, now); err != nil || !seen.RouteReady {
		t.Fatalf("probed route: ready = %t, err = %v", seen.RouteReady, err)
	}
	item.PublicReadyAt = &timestamppb.Timestamp{Nanos: -1}
	if _, err := ParseResourceObservation(report, now); !errors.Is(err, ErrFrame) {
		t.Fatalf("invalid ready time accepted: %v", err)
	}
}
