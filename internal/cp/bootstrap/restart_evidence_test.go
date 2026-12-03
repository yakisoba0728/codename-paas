package bootstrap

import (
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestRestartSigningRequiresNodeReceiptForAppliedOrdinal(t *testing.T) {
	installation := restartEvidenceID(1)
	step := postgres.ManagedStepEvidence{
		Project: restartEvidenceID(2), Environment: restartEvidenceID(3), Resource: restartEvidenceID(4),
		Application: restartEvidenceID(13), Service: restartEvidenceID(5), Placement: restartEvidenceID(6), Revision: restartEvidenceID(7),
		Target: restartEvidenceID(8), Agent: restartEvidenceID(9),
		RestartOrdinal: 43, PreviousOrdinal: 41, Enrollment: 2, Fence: 8,
		Lease: ports.LeaseFence{Key: ports.StepKey{OrganizationID: restartEvidenceID(10), TrustGeneration: 1}},
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	prior := previousRestartReceipt(t, installation, step, private)
	if !matchesRestartReceipt(installation, step, [32]byte(public), prior) {
		t.Fatal("서명된 직전 적용 순번이 거부됨")
	}
	unapproved := step
	unapproved.PreviousOrdinal++
	if matchesRestartReceipt(installation, unapproved, [32]byte(public), prior) {
		t.Fatal("노드가 증명한 것과 다른 적용 순번이 허용됨")
	}
	tampered := prior
	tampered.Signature = slices.Clone(prior.Signature)
	tampered.Signature[0] ^= 1
	if matchesRestartReceipt(installation, step, [32]byte(public), tampered) {
		t.Fatal("변조한 노드 서명이 허용됨")
	}
	tampered = prior
	tampered.Input = previousRestartReceipt(t, installation, unapproved, private).Input
	if matchesRestartReceipt(installation, unapproved, [32]byte(public), tampered) {
		t.Fatal("영수증과 다른 발급 입력이 허용됨")
	}
}

func TestRestartReceiptSelectionSkipsOtherPlacementsAndRevisions(t *testing.T) {
	input := func(placement, revision byte) []byte {
		_, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: restartEvidenceID(13), Service: restartEvidenceID(5), Placement: restartEvidenceID(placement),
			Revision: restartEvidenceID(revision), Slot: 1, Repository: "registry.example.com/example/app",
			ImageDigest: work.Digest{1}, Port: 8080,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	selects := sameRevisionPlacement(postgres.ManagedStepEvidence{Placement: restartEvidenceID(6), Revision: restartEvidenceID(7)})
	for name, tc := range map[string]struct {
		input []byte
		want  bool
	}{
		"same placement and revision": {input(6, 7), true},
		"another placement":           {input(14, 7), false},
		"another revision":            {input(6, 15), false},
		"not a revision input":        {[]byte{0xff}, false},
	} {
		if selects(tc.input) != tc.want {
			t.Errorf("%s: selected %t", name, !tc.want)
		}
	}
}

func previousRestartReceipt(t *testing.T, installation work.ID, step postgres.ManagedStepEvidence, private ed25519.PrivateKey) postgres.RestartReceipt {
	t.Helper()
	key := step.Lease.Key
	key.OperationID = ports.OperationID(restartEvidenceID(11))
	previous := postgres.DockerStep{
		Project: step.Project, Environment: step.Environment, Application: step.Application, Resource: step.Resource, Service: step.Service,
		Revision: step.Revision, Placement: step.Placement, Agent: step.Agent, Target: step.Target,
		Slot: 1, Port: 8080, Repository: "registry.example.com/example/app", ImageDigest: work.Digest{1}, Generation: 1,
		RestartOrdinal: step.PreviousOrdinal,
	}
	input, digest, err := prepareDockerInput(installation, key, previous, retiredInstance{})
	if err != nil {
		t.Fatal(err)
	}
	receipt := &agentwire.Receipt{
		OperationId: work.ID(key.OperationID).String(), Sequence: 1, Attempt: 1, LeaseFence: 1,
		ReceiptPhase: agentwire.Completed, WorkDigest: digest[:], ObservedGeneration: 1,
		ResourceGeneration: 1, ResourceFence: step.Fence - 1, ResourceIds: []string{step.Resource.String()},
		AgentId: step.Agent.String(), TargetId: step.Target.String(),
		TrustGeneration: uint64(key.TrustGeneration), EnrollmentGeneration: step.Enrollment,
		ReportProof: &agentwire.ReportProof{AgentId: step.Agent.String(), SessionId: restartEvidenceID(12).String(),
			KeyId: "node-key", JournalCounter: 1, ReportSequence: 1},
	}
	raw, err := agentwire.SigningInput(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return postgres.RestartReceipt{Input: input, SigningBytes: raw, Signature: ed25519.Sign(private, raw)}
}

func restartEvidenceID(last byte) work.ID {
	return work.ID{6: 0x40, 8: 0x80, 15: last}
}
