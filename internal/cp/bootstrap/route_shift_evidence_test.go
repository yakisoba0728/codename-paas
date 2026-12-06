package bootstrap

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type edgeHistory struct {
	issued postgres.SignedRouteShift
	keys   map[connectorSigner][][ed25519.PublicKeySize]byte
}

func (h edgeHistory) RouteShiftReceipt(context.Context, postgres.ManagedStepEvidence, bool) (postgres.SignedRouteShift, bool, error) {
	return h.issued, true, nil
}

func (h edgeHistory) CertifiedKeys(_ context.Context, agent work.ID, trust, enrollment uint64) ([][ed25519.PublicKeySize]byte, error) {
	return h.keys[connectorSigner{agent: agent, trust: trust, enrollment: enrollment}], nil
}

func TestRouteShiftAcceptsOnlyCertifiedHistoryOfSameEdge(t *testing.T) {
	oldKey, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := workEvidenceStore{installation: restartEvidenceID(1)}
	e := postgres.ManagedStepEvidence{
		Project: restartEvidenceID(2), Environment: restartEvidenceID(3),
		Lease: ports.LeaseFence{Key: ports.StepKey{
			OperationID: ports.OperationID(restartEvidenceID(4)), OrganizationID: restartEvidenceID(5), TrustGeneration: 2,
		}},
		Shift: postgres.DockerRouteShift{
			ID: restartEvidenceID(6), Group: restartEvidenceID(7), Target: restartEvidenceID(8), Agent: restartEvidenceID(9),
			Generation: 4, Enrollment: 3, Step: 2, Host: "app.example.test", Profile: "edge",
		},
	}
	row := signedEdgeHistory(t, store.installation, e, private)
	old := connectorSigner{agent: e.Shift.Agent, trust: row.Trust, enrollment: row.Enrollment}
	next := connectorSigner{agent: e.Shift.Agent, trust: uint64(e.Lease.Key.TrustGeneration), enrollment: e.Shift.Enrollment}
	for name, edit := range map[string]func(*edgeHistory, *postgres.ManagedStepEvidence){
		"same agent across generations": nil,
		"other agent":                   func(_ *edgeHistory, e *postgres.ManagedStepEvidence) { e.Shift.Agent = restartEvidenceID(99) },
		"other target":                  func(_ *edgeHistory, e *postgres.ManagedStepEvidence) { e.Shift.Target = restartEvidenceID(99) },
		"other route":                   func(_ *edgeHistory, e *postgres.ManagedStepEvidence) { e.Shift.ID = restartEvidenceID(99) },
		"other environment":             func(_ *edgeHistory, e *postgres.ManagedStepEvidence) { e.Environment = restartEvidenceID(99) },
		"no historical key":             func(h *edgeHistory, _ *postgres.ManagedStepEvidence) { delete(h.keys, old) },
		"forged signature": func(h *edgeHistory, _ *postgres.ManagedStepEvidence) {
			h.issued.Receipt.Signature = ed25519.Sign(private, []byte("other report"))
		},
		"generation in receipt disagrees with issuance": func(h *edgeHistory, _ *postgres.ManagedStepEvidence) {
			h.issued.Trust = next.trust
			h.keys[connectorSigner{agent: old.agent, trust: next.trust, enrollment: old.enrollment}] = h.keys[old]
		},
		"missing receipt": func(h *edgeHistory, _ *postgres.ManagedStepEvidence) {
			h.issued.Receipt.SigningBytes = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			history := edgeHistory{issued: row, keys: map[connectorSigner][][ed25519.PublicKeySize]byte{
				old: {[ed25519.PublicKeySize]byte(oldKey)}, next: {[ed25519.PublicKeySize]byte(newKey)},
			}}
			approved := e
			if edit != nil {
				edit(&history, &approved)
			}
			got, err := store.checkedRouteShift(t.Context(), history, approved, false)
			if edit == nil {
				if err != nil || got.Operation != row.Operation || got.Generation != row.Generation {
					t.Fatalf("historical shift: %+v, %v", got, err)
				}
			} else if !errors.Is(err, trust.ErrDenied) {
				t.Fatalf("shift evidence must be denied, got %v", err)
			}
		})
	}
}

func signedEdgeHistory(t *testing.T, installation work.ID, step postgres.ManagedStepEvidence, private ed25519.PrivateKey) postgres.SignedRouteShift {
	t.Helper()
	shift := step.Shift
	row := postgres.SignedRouteShift{
		Operation: restartEvidenceID(10), Agent: shift.Agent, Target: shift.Target, Step: shift.Step,
		Generation: shift.Generation - 1, Fence: 3, Sequence: 1, Trust: 1, Enrollment: 2,
	}
	raw, input, err := dockerRouteInput(shift, []runtime.RouteWorkBackend{{Server: restartEvidenceID(11), Address: netip.MustParseAddrPort("10.0.0.4:8080")}}, work.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{WorkAttempt: agentwire.WorkAttempt{
			OperationID: row.Operation, AgentID: row.Agent, TargetID: row.Target,
			Step: row.Step, ResourceGeneration: work.Generation(row.Generation),
		}, InputDigest: input.Digest},
		InstallationID: installation, OrganizationID: step.Lease.Key.OrganizationID, ProjectID: step.Project,
		EnvironmentID: step.Environment, ResourceID: shift.ID, Role: work.RoleEdge, Scope: work.ScopeEnvironment, Input: input,
	})
	if err != nil {
		t.Fatal(err)
	}
	row.Digest = envelope.WorkDigest
	report := &agentwire.Receipt{
		OperationId: row.Operation.String(), Step: uint32(row.Step), Attempt: 1, LeaseFence: 1, Sequence: row.Sequence,
		ReceiptPhase: agentwire.Completed, WorkDigest: row.Digest[:], ObservedGeneration: row.Generation,
		ResourceGeneration: row.Generation, ResourceFence: row.Fence, ResourceIds: []string{shift.ID.String()},
		AgentId: row.Agent.String(), TargetId: row.Target.String(), TrustGeneration: row.Trust, EnrollmentGeneration: row.Enrollment,
		ReportProof: &agentwire.ReportProof{AgentId: row.Agent.String(), SessionId: restartEvidenceID(12).String(),
			KeyId: "node-key", JournalCounter: 1, ReportSequence: 1},
	}
	signed, err := agentwire.SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	row.Receipt = postgres.RestartReceipt{Input: raw, SigningBytes: signed, Signature: ed25519.Sign(private, signed)}
	return row
}
