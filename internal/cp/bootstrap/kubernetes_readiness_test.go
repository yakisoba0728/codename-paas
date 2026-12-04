package bootstrap

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestConnectorShiftWaitsForReadinessAfterAnInterruption(t *testing.T) {
	lab := newConnectorLab(t)
	lab.step.Limits.MinReady = 10 * time.Second
	row := lab.add(connectorWork{operation: work.ID(lab.step.Lease.Key.OperationID), revision: lab.step.Revision,
		stage: runtime.KubernetesPrepare, phase: completed})
	receipt, err := agentwire.DecodeCommittedReceipt(row.SigningBytes, row.Signature)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Second)
	for _, test := range []struct {
		name    string
		samples []int
		floor   uint64
		allow   bool
	}{
		{"nothing reported", nil, 1, false},
		{"unready broke the previous window", []int{0, 5, -10, 15}, 4, false},
		{"new uninterrupted window", []int{0, 5, 10, -15, 20}, 5, true},
		{"a newer report is missing", []int{0, 5, 10}, 4, false},
		{"heartbeat omitted the candidate", []int{0, 5, 10}, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			lab.readiness = nil
			lab.watermark = test.floor
			for i, sample := range test.samples {
				age := time.Duration(sample) * time.Second
				at := now.Add(-age.Abs())
				lab.readiness = append(lab.readiness, connectorReadinessReport(t, lab, receipt, at, uint64(len(test.samples)-i), sample >= 0))
			}
			_, raw, err := lab.history().approvedInput()
			if !test.allow {
				if !errors.Is(err, errConnectorReadiness) || len(raw) != 0 {
					t.Fatalf("unexpected signer result for broken readiness: %v", err)
				}
				return
			}
			selected, decodeErr := agentwire.ReadConnectorRevision(raw)
			if err != nil || decodeErr != nil || selected.Stage != runtime.KubernetesShift {
				t.Fatalf("sustained readiness did not enable SHIFT: %v, %v", err, decodeErr)
			}
		})
	}
}

func connectorReadinessReport(t *testing.T, lab *connectorLab, receipt *agentwire.Receipt, at time.Time, sequence uint64, ready bool) postgres.ReadinessReport {
	t.Helper()
	step := lab.step
	ref := work.ResourceRef{ID: step.Service, Generation: work.Generation(step.Generation), Fence: work.ResourceFence(receipt.ResourceFence)}
	observed := agentwire.CandidateObservation(runtime.CandidateWork{Resource: ref, Applied: runtime.AppliedResource{
		Generation: ref.Generation, WorkDigest: work.Digest(receipt.WorkDigest), OperationID: work.ID(step.Lease.Key.OperationID),
		Step: work.StepNumber(receipt.Step),
	}}, runtime.CandidateObservation{Revision: step.Revision, Image: step.ImageDigest, Instance: work.Digest{1}, Ready: ready, ObservedAt: at})
	observed.Sequence = sequence
	observed.ReportProof = &agentwire.ReportProof{AgentId: step.Agent.String(), SessionId: lab.session.String(),
		KeyId: "node-key", JournalCounter: 1, ReportSequence: sequence}
	raw, err := agentwire.SigningInput(observed)
	if err != nil {
		t.Fatal(err)
	}
	return postgres.ReadinessReport{SigningBytes: raw, Signature: ed25519.Sign(lab.private, raw)}
}
