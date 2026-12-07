//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// N3: a runtime delivery the node journal proves it never accepted had no
// effect. The hold it caused is confirmed without a human resolution and the
// next delivery round is issued under a new step key.
func TestDockerRuntimeSecretUnacceptedDeliveryLeavesHold(t *testing.T) {
	const digest = "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d"
	ctx, admin, dsns := releasedOCIFixture(t, digest)
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org := work.ID{6: 0x40, 8: 0x80, 15: 0x0a}
	ensure := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(work.ID{6: 0x40, 8: 0x80, 15: 0xf2}),
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()
	source, err := worker.DockerStepSource(ctx, ensure)
	require(t, err)
	binding := postgres.DockerSecretBinding{Secret: newFixtureID(t), Ref: work.RuntimeSecret{Key: "APP_TOKEN", Version: newFixtureID(t)}}
	public := sha256.Sum256([]byte("runtime delivery public key fixture"))
	seal := sha256.Sum256(public[:])
	payload := sha256.Sum256([]byte("runtime storage ciphertext fixture"))
	seedDockerRuntimeSecret(t, ctx, admin, org, source, binding, newFixtureID(t), seal, public, payload)

	lost := ensure
	lost.Step, _ = work.DockerSecretStep(ensure.Step, 0)
	input := func(source postgres.DockerStep) ([]byte, work.Digest, error) {
		raw, err := agentwire.EncodeDockerSecretDelivery(source.Target, binding.Ref, agentwire.BuildDeliveryInput{
			Secret: binding.Secret, Version: binding.Ref.Version, KeyID: seal, Sealed: []byte("sealed for an ended session"),
		})
		return raw, sha256.Sum256(raw), err
	}
	_, err = worker.PrepareDockerStep(ctx, lost, input)
	require(t, err)
	require(t, signer.InSigningStep(ctx, installation, lost, func(tx *postgres.SigningStepTx) error {
		return tx.StoreSignature(ctx, 1, "fixture", make([]byte, 64))
	}))
	// The envelope expired without an acknowledgement and the work is held.
	_, err = admin.Exec(ctx, `UPDATE codename.step_signing_intents
SET issued_at=statement_timestamp()-interval '200 seconds',expires_at=statement_timestamp()-interval '150 seconds'
WHERE (org_id,operation_id,step_no)=($1,$2,$3)`, lost.OrganizationID, lost.OperationID, lost.Step)
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.signed_envelopes SET signed_at=statement_timestamp()-interval '190 seconds'
WHERE (org_id,operation_id,step_no)=($1,$2,$3)`, lost.OrganizationID, lost.OperationID, lost.Step)
	require(t, err)
	require(t, worker.HoldUnacknowledged(ctx, org))
	if phase := operationPhase(t, ctx, admin, lost); phase != "Held" {
		t.Fatalf("수락되지 않은 전달이 보류되지 않았습니다: %s", phase)
	}
	stages, _, err := worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if stages[0].Phase != "pending" || stages[0].Unaccepted {
		t.Fatalf("저널 입증 전에 미수락으로 확정했습니다: %+v", stages[0])
	}
	principal, err := model.NewSubject(model.SubjectID(installation), model.SubjectSystem)
	require(t, err)
	scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: org})
	require(t, err)
	require(t, worker.ReconcileHeldReceipts(ctx, scope))
	if phase := operationPhase(t, ctx, admin, lost); phase != "Held" {
		t.Fatalf("입증 없이 보류를 해소했습니다: %s", phase)
	}

	// The node journal proves, after the expiry, that it never accepted it.
	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints c SET journal_proven_counter=c.counter,journal_proven_at=statement_timestamp()
FROM codename.step_signing_intents i
WHERE (i.org_id,i.operation_id,i.step_no)=($1,$2,$3) AND (c.org_id,c.agent_id)=(i.org_id,i.agent_id)`,
		lost.OrganizationID, lost.OperationID, lost.Step)
	require(t, err)
	stages, _, err = worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if stages[0].Step != lost.Step || stages[0].Phase != "pending" || !stages[0].Unaccepted {
		t.Fatalf("미수락 입증을 읽지 못했습니다: %+v", stages[0])
	}
	require(t, worker.ReconcileHeldReceipts(ctx, scope))
	if phase := operationPhase(t, ctx, admin, lost); phase == "Held" {
		t.Fatal("미수락 입증이 있는데도 보류가 남았습니다")
	}
	next := lost
	next.Step, _ = work.NextDockerSecretStep(lost.Step)
	fence, err := worker.PrepareDockerStep(ctx, next, input)
	require(t, err)
	if fence.Attempt != 1 {
		t.Fatalf("다음 라운드가 새 단계 키의 첫 시도가 아닙니다: %+v", fence)
	}
}
