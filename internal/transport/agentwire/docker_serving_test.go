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

func TestDockerServingReportCarriesOneCompleteSnapshot(t *testing.T) {
	now := time.Unix(1000, 0)
	report := resourceObservationFixture(now)
	item := report.Resources[0]
	item.RevisionId = ""
	item.AppliedOperationId, item.AppliedStep, item.AppliedWorkDigest = "", nil, nil
	report.ReportProof.JournalCounter = 0
	digest := work.Digest{1}
	for i := range 32 {
		instance := &agentv1.DockerServingRevision{
			InstanceId: fmt.Sprintf("%064x", i+1), RevisionId: (work.ID{byte(i + 1)}).String(),
			AppliedGeneration: uint64(i + 1), RestartOrdinal: new(uint64(0)),
			PrivateUplink: fmt.Sprintf("[fd01:2345:6789:abcd:ef12:3456:789a:%x]:32768", i+1),
			ImageDigest:   digest[:], SpecDigest: digest[:], PlacementId: (work.ID{99}).String(), Slot: 1,
		}
		item.DockerServingRevisions = append(item.DockerServingRevisions, instance)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.ReportProof.Signature = ed25519.Sign(private, body)
	frame, err := ResourceObservationFrame(report)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := ReadResourceObservationFrame(frame)
	if !ok || len(raw) < resourceObservationMax {
		t.Fatal("fixture did not exercise the larger Docker report boundary")
	}
	decoded := new(Observation)
	if err := Decode(raw, decoded); err != nil {
		t.Fatal(err)
	}
	if seen, err := ParseResourceObservation(decoded, now); err != nil || !seen.DockerServing || seen.Counter != 0 {
		t.Fatalf("could not parse the complete snapshot from an empty journal: %+v, %v", seen, err)
	}
	reordered := workcodec.Clone(decoded)
	slices.Reverse(reordered.Resources[0].DockerServingRevisions)
	if _, err := VerifiedReportInput(reordered, public); err != nil {
		t.Fatal("canonical instance ordering changed the signature")
	}
	stripped := workcodec.Clone(decoded)
	stripped.Resources[0].DockerServingRevisions = nil
	if _, err := VerifiedReportInput(stripped, public); err == nil {
		t.Fatal("removing the snapshot preserved its signature")
	}
	for name, modify := range map[string]func(*agentv1.ResourceObservation){
		"duplicate instance": func(item *agentv1.ResourceObservation) {
			item.DockerServingRevisions[1].InstanceId = item.DockerServingRevisions[0].InstanceId
		},
		"missing ordinal": func(item *agentv1.ResourceObservation) { item.DockerServingRevisions[0].RestartOrdinal = nil },
		"missing binding": func(item *agentv1.ResourceObservation) { item.DockerServingRevisions[0].PlacementId = "" },
		"incomplete work reference": func(item *agentv1.ResourceObservation) {
			item.DockerServingRevisions[0].AppliedWork = &agentv1.DockerAppliedWorkRef{OperationId: (work.ID{101}).String()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := workcodec.Clone(decoded)
			modify(changed.Resources[0])
			if _, err := ParseResourceObservation(changed, now); err == nil {
				t.Fatal("accepted invalid Docker serving evidence")
			}
		})
	}
}
