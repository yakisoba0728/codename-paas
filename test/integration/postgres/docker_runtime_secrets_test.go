//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

func TestDockerRuntimeSecretDeliveryUsesApprovedVersionAndSeal(t *testing.T) {
	const digest = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b"
	ctx, admin, dsns := releasedOCIFixture(t, digest)
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org := work.ID{6: 0x40, 8: 0x80, 15: 0x0a}
	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(work.ID{6: 0x40, 8: 0x80, 15: 0xf2}),
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()

	source, err := worker.DockerStepSource(ctx, key)
	require(t, err)
	binding := postgres.DockerSecretBinding{Secret: newFixtureID(t), Ref: work.RuntimeSecret{Key: "APP_TOKEN", Version: newFixtureID(t)}}
	other := newFixtureID(t)
	public := sha256.Sum256([]byte("runtime delivery public key fixture"))
	seal := sha256.Sum256(public[:])
	payload := sha256.Sum256([]byte("runtime storage ciphertext fixture"))
	seedDockerRuntimeSecret(t, ctx, admin, org, source, binding, other, seal, public, payload)

	source, err = worker.DockerStepSource(ctx, key)
	require(t, err)
	bindings, err := source.RuntimeSecrets.Bindings()
	require(t, err)
	if len(bindings) != 1 || bindings[0] != binding || source.PullKey != seal {
		t.Fatalf("리비전의 파일 전달 결속이 달라졌습니다: %v", bindings)
	}
	wrong := binding
	wrong.Ref.Version = other
	expectCode(t, worker.WithDockerSecretMaterial(ctx, key, source, wrong, unexpectedDockerSecretMaterial(t)), errcode.SECRET001)
	checkDockerRuntimeSecretMaterial(t, ctx, worker, key, source, binding, installation, public, payload)
	delivery, raw := checkDockerRuntimeSecretStage(t, ctx, worker, signer, installation, key, binding, wrong, seal)
	checkDockerRuntimeSecretRounds(t, ctx, admin, worker, signer, installation, key, delivery, binding, seal, raw)

	_, err = admin.Exec(ctx, `UPDATE codename.agent_sealing_keys SET retired_at=clock_timestamp() WHERE (org_id,agent_id,key_id)=($1,$2,$3)`,
		org, source.Agent, seal[:])
	require(t, err)
	expectCode(t, worker.WithDockerSecretMaterial(ctx, key, source, binding, unexpectedDockerSecretMaterial(t)), errcode.SECRET001)
	_, err = admin.Exec(ctx, `UPDATE codename.secret_versions SET revoked_at=clock_timestamp() WHERE (org_id,id)=($1,$2)`, org, binding.Ref.Version)
	require(t, err)
	_, err = worker.DockerStepSource(ctx, key)
	expectCode(t, err, errcode.SECRET001)
}

func seedDockerRuntimeSecret(t *testing.T, ctx context.Context, admin *pgx.Conn, org work.ID, source postgres.DockerStep,
	binding postgres.DockerSecretBinding, other work.ID, seal, public, payload [32]byte) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.secret_refs(org_id,project_id,environment_id,id,secret_key,delivery_mode,platform_generated)
VALUES ($1,$2,$3,$4,$5,'file',true)`, org, source.Project, source.Environment, binding.Secret, binding.Ref.Key)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose)
VALUES ($1,$2,$3,1,'runtime'),($1,$2,$4,2,'runtime')`, org, binding.Secret, binding.Ref.Version, other)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.secret_payloads(org_id,version_id,key_id,ciphertext,purpose)
VALUES ($1,$2,'fixture-storage',$4,'runtime'),($1,$3,'fixture-storage',$4,'runtime')`, org, binding.Ref.Version, other, payload[:])
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.revision_secrets (org_id,project_id,environment_id,application_id,revision_id,service_id,version_id,purpose)
VALUES ($1,$2,$3,$4,$5,$6,$7,'runtime')`, org, source.Project, source.Environment, source.Application, source.Revision, source.Service, binding.Ref.Version)
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.revisions SET immutable_spec=jsonb_set(immutable_spec,
    '{services,service,env}',jsonb_build_object($3::text,jsonb_build_object('secretRef',$4::text))) ||
    jsonb_build_object('runtimeSecretVersions',jsonb_build_object($5::text,jsonb_build_object($3::text,$6::text)))
WHERE (org_id,id)=($1,$2)`, org, source.Revision, binding.Ref.Key, binding.Secret.String(), source.Service.String(), binding.Ref.Version.String())
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.agent_sealing_keys(org_id,agent_id,enrollment_generation,key_id,public_key)
VALUES ($1,$2,1,$3,$4)`, org, source.Agent, seal[:], public[:])
	require(t, err)
}

func unexpectedDockerSecretMaterial(t *testing.T) func(model.ScopeRef, ports.SecretVersionRef, ports.StorageCiphertext, [32]byte) error {
	t.Helper()
	return func(model.ScopeRef, ports.SecretVersionRef, ports.StorageCiphertext, [32]byte) error {
		t.Error("권한이 없는 런타임 시크릿의 암호문이 반환됐습니다")
		return nil
	}
}

func checkDockerRuntimeSecretMaterial(t *testing.T, ctx context.Context, worker *postgres.Store, key ports.StepKey, source postgres.DockerStep,
	binding postgres.DockerSecretBinding, installation work.ID, public, payload [32]byte) {
	t.Helper()
	called := false
	require(t, worker.WithDockerSecretMaterial(ctx, key, source, binding,
		func(scope model.ScopeRef, version ports.SecretVersionRef, ciphertext ports.StorageCiphertext, gotPublic [32]byte) error {
			called = true
			wantScope := model.ScopeRef{InstallationID: installation, OrganizationID: key.OrganizationID, ProjectID: source.Project, EnvironmentID: source.Environment}
			wantVersion := ports.SecretVersionRef{SecretID: binding.Secret, VersionID: binding.Ref.Version, Purpose: work.RuntimeSecretPurpose}
			if scope != wantScope || version != wantVersion || gotPublic != public || ciphertext.KeyID != "fixture-storage" || !bytes.Equal(ciphertext.Data, payload[:]) {
				t.Error("전달에 사용할 범위, 버전, 봉인 키, 저장 암호문이 승인된 값과 다릅니다")
			}
			return nil
		}))
	if !called {
		t.Fatal("승인된 재료를 반환하지 않았습니다")
	}
}

func checkDockerRuntimeSecretStage(t *testing.T, ctx context.Context, worker, signer *postgres.Store,
	installation work.ID, ensure ports.StepKey, binding, wrong postgres.DockerSecretBinding, seal work.Digest) (ports.StepKey, []byte) {
	t.Helper()
	delivery := ensure
	delivery.Step, _ = work.DockerSecretStep(ensure.Step, 1)
	_, err := worker.PrepareDockerStep(ctx, delivery, func(postgres.DockerStep) ([]byte, work.Digest, error) {
		t.Error("등록되지 않은 시크릿 인덱스로 전달 입력을 요청했습니다")
		return nil, work.Digest{}, errcode.SECRET001
	})
	expectCode(t, err, errcode.SECRET001)
	delivery.Step, _ = work.DockerSecretStep(ensure.Step, 0)
	var raw []byte
	_, err = worker.PrepareDockerStep(ctx, delivery, func(source postgres.DockerStep) ([]byte, work.Digest, error) {
		if source.RuntimeDelivery != binding || source.PullKey != seal {
			t.Error("실제 전달 단계가 다른 버전이나 봉인 키를 선택했습니다")
		}
		encoded, err := agentwire.EncodeDockerSecretDelivery(source.Target, binding.Ref, agentwire.BuildDeliveryInput{
			Secret: binding.Secret, Version: binding.Ref.Version, KeyID: seal, Sealed: []byte("sealed fixture"),
		})
		raw = encoded
		return encoded, sha256.Sum256(encoded), err
	})
	require(t, err)
	draft, err := worker.DockerSecretDraft(ctx, delivery, binding, seal)
	require(t, err)
	if len(raw) == 0 || !bytes.Equal(draft, raw) {
		t.Fatal("재시도 초안이 준비한 암호문의 입력을 보존하지 않았습니다")
	}
	if draft, err := worker.DockerSecretDraft(ctx, delivery, wrong, seal); !errors.Is(err, postgres.ErrNotFound) || len(draft) != 0 {
		t.Fatalf("다른 버전으로 전달 초안을 조회했습니다: %v", err)
	}
	stages, issued, err := worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if issued || len(stages) != 1 || stages[0].Step != 0 {
		t.Fatalf("서명되지 않은 초안이 전달로 집계됐습니다: %v", stages)
	}
	require(t, signer.InSigningStep(ctx, installation, delivery, func(tx *postgres.SigningStepTx) error {
		evidence, err := tx.Evidence(ctx)
		require(t, err)
		projected, err := tx.RuntimeSecretBindings(ctx, evidence)
		require(t, err)
		got, err := projected.Bindings()
		require(t, err)
		if len(got) != 1 || got[0] != binding || !bytes.Equal(evidence.Input, raw) {
			t.Fatal("서명자는 승인한 시크릿과 준비한 전달 입력을 함께 읽어야 합니다")
		}
		checkDockerRuntimeSecretIntent(t, ctx, tx, evidence, binding, wrong, seal)
		// Persist a fixture signature to exercise the database's signed-stage projection.
		return tx.StoreSignature(ctx, 1, "fixture", make([]byte, 64))
	}))
	stages, issued, err = worker.DockerSecretStages(ctx, ensure, 1)
	require(t, err)
	if issued || len(stages) != 1 || stages[0].Step != delivery.Step || stages[0].Phase != "pending" || len(stages[0].Proof.Input) != 0 {
		t.Fatalf("작업자는 서명된 전달의 대기 상태만 읽어야 합니다: %v", stages)
	}
	require(t, signer.InSigningStep(ctx, installation, ensure, func(tx *postgres.SigningStepTx) error {
		stages, err := tx.DockerSecretStages(ctx, ensure.Step, 1)
		require(t, err)
		if len(stages) != 1 || stages[0].Step != delivery.Step || stages[0].Seal != seal || !bytes.Equal(stages[0].Proof.Input, raw) {
			t.Fatal("서명자는 대응 전달의 봉인 키와 정규 입력을 읽어야 합니다")
		}
		return nil
	}))
	return delivery, raw
}

func checkDockerRuntimeSecretIntent(t *testing.T, ctx context.Context, tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence,
	binding, wrong postgres.DockerSecretBinding, seal work.Digest) {
	t.Helper()
	matched, err := tx.MatchesRuntimeSecretIntent(ctx, evidence, binding, seal)
	require(t, err)
	if !matched {
		t.Fatal("서명자가 준비된 버전과 봉인 키의 결속을 찾지 못했습니다")
	}
	for _, candidate := range []struct {
		binding postgres.DockerSecretBinding
		seal    work.Digest
	}{{wrong, seal}, {binding, work.Digest{1}}} {
		matched, err := tx.MatchesRuntimeSecretIntent(ctx, evidence, candidate.binding, candidate.seal)
		require(t, err)
		if matched {
			t.Fatal("서명자가 다른 버전 또는 봉인 키를 같은 전달로 인식했습니다")
		}
	}
}
