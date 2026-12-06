//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

func checkDockerRuntimeSecretRounds(t *testing.T, ctx context.Context, admin *pgx.Conn, worker, signer *postgres.Store, installation work.ID,
	ensure, delivery ports.StepKey, binding postgres.DockerSecretBinding, seal work.Digest, original []byte) {
	t.Helper()
	_, _, err := worker.DockerSecretStages(ctx, ensure, work.MaxRuntimeSecrets+1)
	expectCode(t, err, errcode.SECRET001)
	storeDeliveryReceipts(t, ctx, admin, delivery, "original", "31 minutes")
	stages, _, err := worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if stages[0].Step != delivery.Step || stages[0].Fresh || stages[0].Phase != "Completed" ||
		string(stages[0].Accepted.SigningBytes) != "original accepted" || string(stages[0].Proof.SigningBytes) != "original completed" {
		t.Fatal("새 완료 영수증이 원래 수락 증거의 보관 기한을 갱신했습니다")
	}
	previousSession := stages[0].Session
	newSession := newFixtureID(t)
	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints c SET active_session_id=$4
FROM codename.step_signing_intents i
WHERE (i.org_id,i.operation_id,i.step_no)=($1,$2,$3) AND (c.org_id,c.agent_id)=(i.org_id,i.agent_id)`,
		ensure.OrganizationID, ensure.OperationID, delivery.Step, newSession)
	require(t, err)
	stages, _, err = worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if previousSession == (work.ID{}) || stages[0].Session != newSession || string(stages[0].Accepted.SigningBytes) != "original accepted" {
		t.Fatal("세션 변경 뒤 현재 세션과 원래 수락 영수증을 함께 반환해야 합니다")
	}

	refresh := delivery
	refresh.Step, _ = work.NextDockerSecretStep(delivery.Step)
	var refreshed []byte
	_, err = worker.PrepareDockerStep(ctx, refresh, func(source postgres.DockerStep) ([]byte, work.Digest, error) {
		if source.RuntimeDelivery != binding {
			t.Error("갱신 라운드가 원래 단계와 다른 시크릿을 선택했습니다")
		}
		raw, err := agentwire.EncodeDockerSecretDelivery(source.Target, binding.Ref, agentwire.BuildDeliveryInput{
			Secret: binding.Secret, Version: binding.Ref.Version, KeyID: seal, Sealed: []byte("sealed for refreshed session"),
		})
		refreshed = raw
		return raw, sha256.Sum256(raw), err
	})
	require(t, err)
	require(t, signer.InSigningStep(ctx, installation, refresh, func(tx *postgres.SigningStepTx) error {
		return tx.StoreSignature(ctx, 1, "fixture", make([]byte, 64))
	}))
	storeDeliveryReceipts(t, ctx, admin, refresh, "refresh", "5 minutes")
	// An overlapping operation must not satisfy this consumer, even with the
	// same secret, agent, and a later round number.
	insertUnrelatedRuntimeDelivery(t, ctx, admin, refresh)
	require(t, signer.InSigningStep(ctx, installation, ensure, func(tx *postgres.SigningStepTx) error {
		stages, err := tx.DockerSecretStages(ctx, ensure.Step, 2)
		require(t, err)
		if len(stages) != 2 || stages[1].Step != 0 || stages[0].Step != refresh.Step ||
			stages[0].Session != newSession || !stages[0].Fresh || !bytes.Equal(stages[0].Proof.Input, refreshed) ||
			bytes.Equal(refreshed, original) || string(stages[0].Accepted.SigningBytes) != "refresh accepted" ||
			string(stages[0].Proof.SigningBytes) != "refresh completed" {
			t.Fatal("서명자가 현재 라운드와 수락·완료 증거를 같은 전달로 묶지 못했습니다")
		}
		return nil
	}))
	_, err = worker.PrepareDockerStep(ctx, ensure, func(source postgres.DockerStep) ([]byte, work.Digest, error) {
		refs, err := source.RuntimeSecrets.Refs()
		require(t, err)
		input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: source.Application, Service: source.Service, Revision: source.Revision, Placement: source.Placement,
			Port: source.Port, Slot: source.Slot, Repository: source.Repository, ImageDigest: source.ImageDigest, Secrets: refs,
		})
		return raw, input.Digest, err
	})
	require(t, err)
	require(t, signer.InSigningStep(ctx, installation, ensure, func(tx *postgres.SigningStepTx) error {
		return tx.StoreSignature(ctx, 1, "fixture", make([]byte, 64))
	}))
	stages, issued, err := worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if !issued || len(stages) != 0 {
		t.Fatal("시크릿을 소비하는 EnsureRevision이 서명된 뒤 전달을 다시 집계했습니다")
	}
}

func storeDeliveryReceipts(t *testing.T, ctx context.Context, admin *pgx.Conn, delivery ports.StepKey, label, acceptedAge string) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.work_receipts
    (org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,phase,observed_generation,report_counter,
    report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature,committed_at)
SELECT org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,proof.phase,resource_generation,proof.counter,
    sha256(proof.body),sha256(proof.body),proof.body,'fixture',decode(repeat('00',64),'hex'),proof.recorded_at
FROM codename.step_signing_intents CROSS JOIN (VALUES
    ('Accepted',1,convert_to($4 || ' accepted','UTF8'),statement_timestamp()-$5::interval),
    ('Completed',2,convert_to($4 || ' completed','UTF8'),statement_timestamp())
) AS proof(phase,counter,body,recorded_at)
WHERE (org_id,operation_id,step_no)=($1,$2,$3)`, delivery.OrganizationID, delivery.OperationID, delivery.Step, label, acceptedAge)
	require(t, err)
}

func insertUnrelatedRuntimeDelivery(t *testing.T, ctx context.Context, admin *pgx.Conn, source ports.StepKey) {
	t.Helper()
	previous := work.ID{6: 0x40, 8: 0x80, 15: 0xf1}
	next, _ := work.NextDockerSecretStep(source.Step)
	for _, other := range []struct {
		operation work.ID
		step      work.StepNumber
	}{{previous, next}, {work.ID(source.OperationID), next + work.DockerSecretStride}} {
		_, err := admin.Exec(ctx, `WITH step AS (
    INSERT INTO codename.operation_steps(org_id,operation_id,step_no,work_digest,target_id,agent_id,attempt)
    SELECT org_id,$4,$5,work_digest,target_id,agent_id,attempt FROM codename.operation_steps
    WHERE (org_id,operation_id,step_no)=($1,$2,$3)
), intent AS (
    INSERT INTO codename.step_signing_intents
    SELECT org_id,$4,$5,sequence_no,attempt,target_id,agent_id,role,resource_id,resource_generation,resource_fence,work_digest,
           sha256(convert_to($4::uuid::text||':'||$5::integer::text,'UTF8')),authorized_action,canonical_input,issued_at,expires_at,
           policy_generation,enrollment_generation,trust_generation,lease_fence,delivery_key_id,delivery_secret_id,delivery_secret_version_id,delivery_purpose
    FROM codename.step_signing_intents WHERE (org_id,operation_id,step_no)=($1,$2,$3)
    RETURNING org_id,operation_id,step_no,sequence_no
)
INSERT INTO codename.signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature)
SELECT org_id,operation_id,step_no,sequence_no,'fixture',decode(repeat('00',64),'hex') FROM intent`,
			source.OrganizationID, source.OperationID, source.Step, other.operation, other.step)
		require(t, err)
	}
}
