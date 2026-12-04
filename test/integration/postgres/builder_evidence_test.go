//go:build integration

package postgres_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestBuilderSignerEvidenceReadsUseRestrictedGrants(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	store, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer store.Close()
	scope := postgres.AgentScope{Installation: newFixtureID(t), Org: newFixtureID(t), Agent: newFixtureID(t)}
	err = store.InAgentTx(ctx, scope, false, func(tx *postgres.AgentTx) error {
		identity := postgres.AgentIdentityRow{Target: newFixtureID(t), Trust: 1, Enrollment: 1, RoleNames: []string{"builder"}}
		if _, err := tx.PendingWork(ctx, identity); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("서명된 빌더 작업이 없는 경우: %v", err)
		}
		receipt := postgres.CommittedNodeReceipt{Operation: newFixtureID(t), Step: 1, Sequence: 1}
		if _, err := tx.BuilderExecutionExpiry(ctx, receipt); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("검증된 빌더 작업이 없는 리스 조회: %v", err)
		}
		if _, err := tx.SignedBuildIntent(ctx, receipt); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("서명된 빌드 근거가 없는 경우: %v", err)
		}
		return nil
	})
	require(t, err)
	key := ports.StepKey{OrganizationID: scope.Org, OperationID: ports.OperationID(newFixtureID(t)),
		TrustGeneration: 1, Step: work.BuildStepStart, HolderID: newFixtureID(t)}
	require(t, store.InSigningStep(ctx, scope.Installation, key, func(tx *postgres.SigningStepTx) error {
		if _, err := tx.BuildApproval(ctx); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("API 빌드 승인 조회: %v", err)
		}
		if _, err := tx.BuildProposal(ctx); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("빌드 제안 조회: %v", err)
		}
		if _, _, err := tx.BuildTerminalProof(ctx, key.Step, 0); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("검증한 빌드 영수증 조회: %v", err)
		}
		return nil
	}))
	var signerRead, signerDisplayRead, workerWrite, signerInsert bool
	require(t, admin.QueryRow(ctx, `
SELECT has_column_privilege('codename_signer','codename.change_plans','runbuild_source','SELECT'),
       has_column_privilege('codename_signer','codename.change_plans','sanitized_diff','SELECT'),
       has_column_privilege('codename_worker','codename.change_plans','runbuild_source','UPDATE')
       OR has_column_privilege('codename_worker','codename.change_plans','runbuild_source','INSERT')
       OR has_column_privilege('codename_worker','codename.builder_terminal_receipts','phase','INSERT'),
       has_column_privilege('codename_signer','codename.builder_terminal_receipts','phase','INSERT')
`).Scan(&signerRead, &signerDisplayRead, &workerWrite, &signerInsert))
	if !signerRead || signerDisplayRead || workerWrite || !signerInsert {
		t.Fatal("API 승인과 검증 영수증 권한이 올바르지 않습니다")
	}
}

func TestSignedRunBuildRequiresCurrentApproval(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	runSQLFixture(t, ctx, admin, dsns, "signed_runbuild.sql")

	store, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer store.Close()
	scope := postgres.AgentScope{Installation: mustID(t, observationInstallation), Org: mustID(t, observationOrg),
		Agent: mustID(t, "00000000-0000-4000-8000-00000000003b")}
	identity := postgres.AgentIdentityRow{Target: mustID(t, "00000000-0000-4000-8000-00000000003a"),
		Trust: 1, Enrollment: 1, RoleNames: []string{"builder"}}
	operation := mustID(t, "00000000-0000-4000-8000-000000000031")

	var receipt postgres.CommittedNodeReceipt
	require(t, store.InAgentTx(ctx, scope, false, func(tx *postgres.AgentTx) error {
		pending, intent, err := tx.PendingBuilderWork(ctx, identity)
		if err != nil {
			return err
		}
		receipt = pending
		if receipt.Operation != operation || receipt.Step != work.BuildStepStart || receipt.Sequence != 1 || len(intent.Signature) == 0 {
			t.Fatalf("철회 전 서명된 RunBuild 조회: %+v", receipt)
		}
		expiry, err := tx.BuilderExecutionExpiry(ctx, receipt)
		if err != nil {
			return err
		}
		if !expiry.After(time.Now()) {
			t.Fatalf("철회 전 실행 리스 만료 시각: %v", expiry)
		}
		return nil
	}))

	const token = "00000000-0000-4000-8000-000000000030"
	result, err := admin.Exec(ctx, "UPDATE codename.api_tokens SET revoked_at=now() WHERE (org_id,id)=($1,$2)", scope.Org, token)
	require(t, err)
	if result.RowsAffected() != 1 {
		t.Fatalf("철회한 토큰 수: %d", result.RowsAffected())
	}
	// Use separate transactions to mirror relay and renewal and to bind the
	// signer scope afresh for both reads.
	require(t, store.InAgentTx(ctx, scope, false, func(tx *postgres.AgentTx) error {
		if _, _, err := tx.PendingBuilderWork(ctx, identity); !errors.Is(err, postgres.ErrNotFound) {
			t.Errorf("토큰 철회 후 RunBuild 전달 오류 = %v, 기대값 ErrNotFound", err)
		}
		return nil
	}))
	require(t, store.InAgentTx(ctx, scope, false, func(tx *postgres.AgentTx) error {
		if _, err := tx.BuilderExecutionExpiry(ctx, receipt); !errors.Is(err, postgres.ErrNotFound) {
			t.Errorf("토큰 철회 후 실행 리스 갱신 오류 = %v, 기대값 ErrNotFound", err)
		}
		return nil
	}))
}
