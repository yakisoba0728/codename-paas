package bootstrap

import (
	"crypto/ed25519"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestSignerRequiresRuntimeSecretReceiptForExactDeployStep(t *testing.T) {
	installation := restartEvidenceID(1)
	evidence := postgres.ManagedStepEvidence{Project: restartEvidenceID(2), Environment: restartEvidenceID(3),
		Resource: restartEvidenceID(4), Target: restartEvidenceID(5), Agent: restartEvidenceID(6), Generation: 1, Fence: 2,
		Enrollment: 1, Lease: ports.LeaseFence{Key: ports.StepKey{
			OrganizationID: restartEvidenceID(7), OperationID: ports.OperationID(restartEvidenceID(8)), Step: 4, TrustGeneration: 1,
		}}}
	secret := postgres.DockerSecretBinding{Ref: work.RuntimeSecret{Key: "APP_PASSWORD", Version: restartEvidenceID(9)}, Secret: restartEvidenceID(10)}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node := postgres.AgentIdentityRow{PublicKey: [32]byte(public), SealID: work.Digest{1}}
	store := workEvidenceStore{installation: installation}
	step, _ := work.DockerSecretStep(evidence.Lease.Key.Step, 0)
	session := restartEvidenceID(11)

	for _, tc := range []struct {
		name      string
		operation ports.OperationID
		step      work.StepNumber
		version   work.ID
		session   work.ID
		accepted  work.ID
		ok        bool
	}{
		{"같은 배포·단계·버전·세션", evidence.Lease.Key.OperationID, step, secret.Ref.Version, session, session, true},
		{"다른 배포", ports.OperationID(restartEvidenceID(12)), step, secret.Ref.Version, session, session, false},
		{"다른 단계", evidence.Lease.Key.OperationID, step + 1, secret.Ref.Version, session, session, false},
		{"다른 버전", evidence.Lease.Key.OperationID, step, restartEvidenceID(13), session, session, false},
		{"이전 세션", evidence.Lease.Key.OperationID, step, secret.Ref.Version, restartEvidenceID(14), restartEvidenceID(14), false},
		{"새 세션으로 재생한 이전 완료", evidence.Lease.Key.OperationID, step, secret.Ref.Version, session, restartEvidenceID(14), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proposed := secret
			proposed.Ref.Version = tc.version
			raw, err := agentwire.EncodeDockerSecretDelivery(evidence.Target, proposed.Ref, agentwire.BuildDeliveryInput{
				Secret: proposed.Secret, Version: proposed.Ref.Version, KeyID: node.SealID, Sealed: []byte("sealed"),
			})
			if err != nil {
				t.Fatal(err)
			}
			key := evidence.Lease.Key
			key.Step, key.OperationID = tc.step, tc.operation
			proof := makeRuntimeSecretReceipt(t, installation, evidence, key, tc.session, raw, private, false)
			accepted := makeRuntimeSecretReceipt(t, installation, evidence, key, tc.accepted, raw, private, true)
			stage := postgres.DockerSecretStage{Step: tc.step, Seal: node.SealID, Accepted: accepted,
				ImagePullStage: postgres.ImagePullStage{Proof: proof, Phase: "Completed", Session: session, Fresh: true}}
			if ok := store.matchesRuntimeDelivery(evidence, node, stage, 0, secret); ok != tc.ok {
				t.Fatalf("전달 영수증 승인=%v, 기대=%v", ok, tc.ok)
			}
			if tc.accepted != session {
				next, _ := work.NextDockerSecretStep(step)
				if decision, index, selected := nextRuntimeDelivery(evidence.Lease.Key.Step, node.SealID, []postgres.DockerSecretStage{stage}); decision != runtimeSend || index != 0 || selected != next {
					t.Fatal("이전 세션의 전달에 새로 봉인할 단계를 배정하지 않았습니다")
				}
			}
		})
	}
}

func makeRuntimeSecretReceipt(t *testing.T, installation work.ID, e postgres.ManagedStepEvidence, key ports.StepKey, session work.ID,
	input []byte, private ed25519.PrivateKey, accepted bool) postgres.RestartReceipt {
	t.Helper()
	parsed, err := agentwire.DecodeSignerInput(input)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := dockerInputDigest(installation, key, postgres.DockerStep{Project: e.Project, Environment: e.Environment,
		Target: e.Target, Agent: e.Agent, Resource: e.Resource, Generation: e.Generation}, parsed, input)
	if err != nil {
		t.Fatal(err)
	}
	receipt := &agentwire.Receipt{
		OperationId: work.ID(key.OperationID).String(), Step: uint32(key.Step), Sequence: 1, Attempt: 1, LeaseFence: 1,
		ReceiptPhase: agentwire.Completed, WorkDigest: digest[:], ObservedGeneration: 1,
		ResourceGeneration: e.Generation, ResourceFence: 1, ResourceIds: []string{e.Resource.String()},
		AgentId: e.Agent.String(), TargetId: e.Target.String(), TrustGeneration: 1, EnrollmentGeneration: 1,
		ReportProof: &agentwire.ReportProof{AgentId: e.Agent.String(), SessionId: session.String(),
			KeyId: "node-key", JournalCounter: 1, ReportSequence: 1},
	}
	if accepted {
		receipt.ReceiptPhase, receipt.ObservedGeneration, receipt.ResourceIds = agentwire.Accepted, 0, nil
	}
	signing, err := agentwire.SigningInput(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return postgres.RestartReceipt{Input: input, SigningBytes: signing, Signature: ed25519.Sign(private, signing)}
}
