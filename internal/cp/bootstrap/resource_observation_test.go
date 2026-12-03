package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type observationFixtureTx struct {
	ports.TenantTx
	key     ed25519.PublicKey
	reports []runtime.ResourceReport
	signed  []runtime.SignedResourceReport
}

func (tx *observationFixtureTx) RecordResourceObservation(_ context.Context, report runtime.ResourceReport,
	signed runtime.SignedResourceReport, verify func([32]byte) bool) error {
	if !verify([32]byte(tx.key)) {
		return errcode.AGENT003
	}
	tx.reports, tx.signed = append(tx.reports, report), append(tx.signed, signed)
	return nil
}

func signedResourceObservation(t *testing.T, key ed25519.PrivateKey, at time.Time, change func(*agentwire.Observation)) *agentwire.Observation {
	t.Helper()
	session := work.ID{9}
	challenge := work.SessionChallenge(session)
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2}
	report := agentwire.RuntimeObservation(ref, runtime.Observation{Ready: true, RevisionID: work.ID{4}, ObservedAt: at,
		Conditions: []work.ResourceCondition{work.ResourceReady}},
		runtime.AppliedResource{Generation: 2, RevisionID: work.ID{4}, WorkDigest: work.Digest{5}, OperationID: work.ID{6}, Step: 1})
	report.Sequence = 3
	report.ReportProof = &agentwire.ReportProof{AgentId: (work.ID{8}).String(), SessionId: session.String(), KeyId: "node-key",
		SessionChallenge: challenge[:], JournalCounter: 7, ReportSequence: 3}
	if change != nil {
		change(report)
	}
	input, err := agentwire.SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.ReportProof.Signature = ed25519.Sign(key, input)
	return report
}

func resourceObservationFrame(t *testing.T, report *agentwire.Observation) []byte {
	t.Helper()
	frame, err := agentwire.ResourceObservationFrame(report)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestResourceObservationFrameKeepsTheSignedReport(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	report := signedResourceObservation(t, private, time.Now(), nil)
	tx := &observationFixtureTx{key: public}
	handled, err := ProcessRuntimeReportFrame(t.Context(), tx, resourceObservationFrame(t, report))
	if !handled || err != nil || len(tx.signed) != 1 {
		t.Fatalf("handled = %v, err = %v, recorded = %d", handled, err, len(tx.signed))
	}
	input, err := agentwire.SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	content, err := agentwire.ResourceObservationDigest(report)
	if err != nil {
		t.Fatal(err)
	}
	seen, signed := tx.reports[0], tx.signed[0]
	if seen.Agent != (work.ID{8}) || seen.Session != (work.ID{9}) || seen.Resource != (work.ID{1}) || seen.Revision != (work.ID{4}) ||
		seen.Generation != 2 || seen.Counter != 7 || seen.Sequence != 3 {
		t.Fatalf("recorded report = %+v", seen)
	}
	if !bytes.Equal(signed.SigningBytes, input) || !ed25519.Verify(public, signed.SigningBytes, signed.Signature) ||
		signed.KeyID != "node-key" || signed.ContentDigest != content {
		t.Fatalf("recorded evidence does not replay the node signature: %+v", signed)
	}
	var row struct {
		Resource string `json:"resource_id"`
		Revision string `json:"revision_id"`
		Ready    bool   `json:"ready"`
	}
	if err := json.Unmarshal(signed.Observation, &row); err != nil || row.Resource != (work.ID{1}).String() ||
		row.Revision != (work.ID{4}).String() || !row.Ready {
		t.Fatalf("observation projection = %s, err = %v", signed.Observation, err)
	}
}

func TestResourceObservationFrameRejectsUnverifiedReports(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	valid := resourceObservationFrame(t, signedResourceObservation(t, private, now, nil))
	cases := []struct {
		name  string
		frame []byte
		tx    ports.TenantTx
		want  error
	}{
		{"other key", valid, &observationFixtureTx{key: other}, errcode.AGENT003},
		{"challenge of another session", resourceObservationFrame(t, signedResourceObservation(t, private, now, func(r *agentwire.Observation) {
			r.ReportProof.SessionChallenge = make([]byte, 32)
		})), &observationFixtureTx{key: public}, errcode.AGENT003},
		{"no revision generation", resourceObservationFrame(t, signedResourceObservation(t, private, now, func(r *agentwire.Observation) {
			r.ObservedGeneration++
		})), &observationFixtureTx{key: public}, errcode.AGENT003},
		{"undecodable", []byte{0, 254, 0xff, 0xff}, &observationFixtureTx{key: public}, errcode.AGENT003},
		{"stale", resourceObservationFrame(t, signedResourceObservation(t, private, now.Add(-3*time.Minute), nil)),
			&observationFixtureTx{key: public}, nil},
		{"store without observations", valid, inventoryFixtureTx{}, errcode.PLATFORM001},
	}
	for _, tc := range cases {
		handled, err := ProcessRuntimeReportFrame(t.Context(), tc.tx, tc.frame)
		if !handled || !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: handled = %v, err = %v, want %v", tc.name, handled, err, tc.want)
		}
		if tx, ok := tc.tx.(*observationFixtureTx); ok && len(tx.signed) != 0 {
			t.Errorf("%s: recorded %d reports", tc.name, len(tx.signed))
		}
	}
}
