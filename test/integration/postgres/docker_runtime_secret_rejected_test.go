//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

// A Rejected runtime delivery had no effect. Its step key is leased once more
// instead of holding the operation as a result of unknown effect.
func TestDockerRuntimeSecretRejectedDeliveryReissuesOnce(t *testing.T) {
	const digest = "6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c"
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

	rejected := ensure
	rejected.Step, _ = work.DockerSecretStep(ensure.Step, 0)
	input := func(source postgres.DockerStep) ([]byte, work.Digest, error) {
		raw, err := agentwire.EncodeDockerSecretDelivery(source.Target, binding.Ref, agentwire.BuildDeliveryInput{
			Secret: binding.Secret, Version: binding.Ref.Version, KeyID: seal, Sealed: []byte("sealed before a rejection"),
		})
		return raw, sha256.Sum256(raw), err
	}
	first, err := worker.PrepareDockerStep(ctx, rejected, input)
	require(t, err)
	require(t, signer.InSigningStep(ctx, installation, rejected, func(tx *postgres.SigningStepTx) error {
		return tx.StoreSignature(ctx, 1, "fixture", make([]byte, 64))
	}))
	rejectRuntimeDelivery(t, ctx, admin, rejected, 1)
	stages, _, err := worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if stages[0].Step != rejected.Step || stages[0].Phase != "Rejected" || stages[0].Attempt != 1 {
		t.Fatalf("거부된 전달의 단계와 시도를 읽지 못했습니다: %+v", stages[0])
	}
	second, err := worker.PrepareDockerStep(ctx, rejected, input)
	require(t, err)
	if first.Attempt != 1 || second.Attempt != 2 || second.WorkDigest != first.WorkDigest || second.Token <= first.Token {
		t.Fatalf("거부 뒤 같은 단계 키의 다음 시도를 임대하지 못했습니다: %+v → %+v", first, second)
	}
	if phase := operationPhase(t, ctx, admin, rejected); phase == "Held" {
		t.Fatal("거부된 전달의 재발급이 작업을 보류했습니다")
	}
	require(t, signer.InSigningStep(ctx, installation, rejected, func(tx *postgres.SigningStepTx) error {
		return tx.StoreSignature(ctx, 2, "fixture", make([]byte, 64))
	}))
	rejectRuntimeDelivery(t, ctx, admin, rejected, 2)
	stages, _, err = worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if stages[0].Phase != "Rejected" || stages[0].Attempt != 2 {
		t.Fatalf("두 번째 거부를 최신 시도로 읽지 못했습니다: %+v", stages[0])
	}
	// No further attempt is admitted on the receipt path; the release fails.
	_, err = worker.PrepareDockerStep(ctx, rejected, input)
	expectCode(t, err, errcode.WORK002)
}

func rejectRuntimeDelivery(t *testing.T, ctx context.Context, admin *pgx.Conn, key ports.StepKey, attempt int) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.work_receipts
    (org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,phase,observed_generation,result_code,report_counter,
    report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
SELECT org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,'Rejected',0,'E-RUN-002',$4+10,
    sha256('rejected'::bytea),sha256('rejected'::bytea),'rejected'::bytea,'fixture',decode(repeat('00',64),'hex')
FROM codename.step_signing_intents WHERE (org_id,operation_id,step_no,attempt)=($1,$2,$3,$4)`,
		key.OrganizationID, key.OperationID, key.Step, attempt)
	require(t, err)
	// The receipt path releases the lease without completing the step.
	_, err = admin.Exec(ctx, `UPDATE codename.operation_steps SET lease_holder=NULL,lease_expires_at=NULL
WHERE (org_id,operation_id,step_no)=($1,$2,$3)`, key.OrganizationID, key.OperationID, key.Step)
	require(t, err)
}

func operationPhase(t *testing.T, ctx context.Context, admin *pgx.Conn, key ports.StepKey) string {
	t.Helper()
	var phase string
	require(t, admin.QueryRow(ctx, `SELECT phase::text FROM codename.operations WHERE (org_id,id)=($1,$2)`,
		key.OrganizationID, key.OperationID).Scan(&phase))
	return phase
}
