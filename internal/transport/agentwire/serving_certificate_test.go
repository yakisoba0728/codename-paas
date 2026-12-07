package agentwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

// servedRouteFixture is a probed route report. served, when set, is the leaf the route probe verified.
func servedRouteFixture(at time.Time, served *runtime.ServingCertificate) *Observation {
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	report := RuntimeObservation(ref, runtime.Observation{ObservedAt: at,
		Edge: &runtime.RouteObservation{Resource: ref, ReadyAt: at, Certificate: served}},
		runtime.AppliedResource{Generation: ref.Generation, WorkDigest: work.Digest{5}, OperationID: work.ID{6}, Step: 1})
	report.Sequence = 7
	report.ReportProof = &workcodec.ReportProof{AgentId: (work.ID{8}).String(), SessionId: (work.ID{9}).String(),
		KeyId: "key", SessionChallenge: make([]byte, 32), ReportSequence: 7, JournalCounter: 2}
	return report
}

func servedLeaf() *runtime.ServingCertificate {
	return &runtime.ServingCertificate{LeafSHA256: sha256.Sum256([]byte("leaf")), NotAfter: time.Unix(2000, 0).UTC(),
		ServerName: "app.example.test"}
}

func TestRouteObservationCarriesTheVerifiedLeaf(t *testing.T) {
	now := time.Unix(1000, 0)
	served := servedLeaf()
	report := servedRouteFixture(now, served)
	item := report.Resources[0].GetServingCertificate()
	if item == nil || !bytes.Equal(item.GetLeafSha256(), served.LeafSHA256[:]) || !item.GetNotAfter().AsTime().Equal(served.NotAfter) ||
		item.GetServerName() != "app.example.test" {
		t.Fatalf("serving certificate = %+v", item)
	}
	got, err := ParseResourceObservation(report, now)
	if err != nil || got.Certificate == nil || *got.Certificate != *served || !got.RouteReady {
		t.Fatalf("parsed = %+v, err = %v", got, err)
	}
	// A probe that verified nothing reports no certificate, and an incomplete leaf is not reported.
	for name, change := range map[string]func(*runtime.ServingCertificate){
		"no expiry": func(c *runtime.ServingCertificate) { c.NotAfter = time.Time{} },
		"no digest": func(c *runtime.ServingCertificate) { c.LeafSHA256 = work.Digest{} },
		"bad name":  func(c *runtime.ServingCertificate) { c.ServerName = "127.0.0.1" },
	} {
		leaf := servedLeaf()
		change(leaf)
		if servedRouteFixture(now, leaf).Resources[0].ServingCertificate != nil {
			t.Fatalf("%s: an unverified leaf was reported", name)
		}
	}
	if servedRouteFixture(now, nil).Resources[0].ServingCertificate != nil {
		t.Fatal("a route without a verified probe reported a certificate")
	}
}

func TestServingCertificateParsesOnlyOnAValidRouteReport(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, change := range map[string]func(*agentv1.ResourceObservation){
		"no route":     func(r *agentv1.ResourceObservation) { r.RouteGeneration, r.PublicReadyAt = nil, nil },
		"short digest": func(r *agentv1.ResourceObservation) { r.ServingCertificate.LeafSha256 = []byte{1} },
		"zero digest":  func(r *agentv1.ResourceObservation) { r.ServingCertificate.LeafSha256 = make([]byte, 32) },
		"no expiry":    func(r *agentv1.ResourceObservation) { r.ServingCertificate.NotAfter = nil },
		"bad expiry": func(r *agentv1.ResourceObservation) {
			r.ServingCertificate.NotAfter = &timestamppb.Timestamp{Nanos: -1}
		},
		"bad name": func(r *agentv1.ResourceObservation) { r.ServingCertificate.ServerName = "Not A Host" },
	} {
		report := servedRouteFixture(now, servedLeaf())
		change(report.Resources[0])
		if _, err := ParseResourceObservation(report, now); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: parse error = %v", name, err)
		}
	}
}

// TestServingCertificateSigningVector fixes the signing input of a route report with and without the leaf. Without
// the field the bytes are those of the same report built before field 30 existed (0f50f847); with it they change
// only by the field.
func TestServingCertificateSigningVector(t *testing.T) {
	now := time.Unix(1000, 0)
	without, err := SigningInput(servedRouteFixture(now, nil))
	if err != nil {
		t.Fatal(err)
	}
	report := servedRouteFixture(now, servedLeaf())
	with, err := SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.Resources[0].ServingCertificate = nil
	cleared, err := SigningInput(report)
	if err != nil || !bytes.Equal(cleared, without) || bytes.Equal(with, without) {
		t.Fatalf("serving certificate changes more than its own field: err = %v", err)
	}
	const (
		wantWithout = "63133fc762c3919db7042c7717b86cdfa51dcf80b6915f7d49394b306ba7cc04"
		wantWith    = "a6fb2bc2c40bd536c7c1695763aec3b7a0d68d72be880de7024542c3732ff88b"
	)
	for name, pair := range map[string][2]string{
		"without": {hex.EncodeToString(sha256Sum(without)), wantWithout},
		"with":    {hex.EncodeToString(sha256Sum(with)), wantWith},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: signing input sha256 = %s, want %s", name, pair[0], pair[1])
		}
	}
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}
