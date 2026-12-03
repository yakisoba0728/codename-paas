//go:build integration

package postgres_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestBuilderSignerEvidenceReadsUseExistingGrants(t *testing.T) {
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
		identity := postgres.AgentIdentityRow{Target: newFixtureID(t), Trust: 1, Enrollment: 1}
		if _, _, err := tx.PendingBuilderWork(ctx, identity); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("서명된 빌더 작업이 없는 경우: %v", err)
		}
		receipt := postgres.CommittedNodeReceipt{Operation: newFixtureID(t), Step: 1, Sequence: 1}
		if _, err := tx.SignedBuildIntent(ctx, receipt); !errors.Is(err, postgres.ErrNotFound) {
			t.Fatalf("서명된 빌드 근거가 없는 경우: %v", err)
		}
		return nil
	})
	require(t, err)
}
