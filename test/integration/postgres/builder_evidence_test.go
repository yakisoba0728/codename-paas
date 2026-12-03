//go:build integration

package postgres_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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
