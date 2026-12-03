//go:build integration

package postgres_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	local "github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

// R6DV-008, 12 §4.4: the candidate's migration executor runs as the migrator,
// gives up instead of waiting for another run inside PostgreSQL, refuses a
// schema outside its embedded migrations before any DDL and leaves every
// migration recorded once. FV-R6D-002: goose's session and the executor's
// wait for a lock at most ports.MigrationLockTimeout.
func TestPostgresExpandSchema(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	goose := os.Getenv("CN_TEST_GOOSE")
	expand := func(dsn string) error { return bootstrap.ExpandSchema(ctx, dsn, goose) }
	history := func() map[int64]int { return migrationHistory(t, ctx, admin) }
	queued := func() bool {
		t.Helper()
		var exists bool
		require(t, admin.QueryRow(ctx, "SELECT to_regclass('codename_queue.river_job') IS NOT NULL").Scan(&exists))
		return exists
	}
	embedded, partial := embeddedHistory(t, root, 0), embeddedHistory(t, root, 6)

	if err := expand(dsns["api"]); !errors.Is(err, postgres.ErrRoleConnection) {
		t.Fatalf("expand as the API role: %v", err)
	}
	holder := connect(t, ctx, adminDSN)
	execute(t, ctx, holder, "SELECT pg_advisory_lock(hashtextextended('codename.migrations', 0))")
	if err := expand(dsns["migrator"]); !errors.Is(err, ports.ErrMigrationBusy) || len(history()) != 0 || queued() {
		t.Fatalf("expand under another run's lock: %v", err)
	}
	require(t, holder.Close(ctx))

	run(t, ctx, goose, "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"), "-dir", filepath.Join(root, "db/migrations"),
		"-table", "codename_migrations.goose_db_version", "up-to", "6")
	for _, record := range []string{"9999", "6"} {
		execute(t, ctx, admin, "INSERT INTO codename_migrations.goose_db_version (version_id, is_applied) VALUES ("+record+", true)")
		if err := expand(dsns["migrator"]); !errors.Is(err, bootstrap.ErrMigrationSchema) {
			t.Fatalf("expand over a record of version %s: %v", record, err)
		}
		execute(t, ctx, admin, "DELETE FROM codename_migrations.goose_db_version WHERE id = (SELECT max(id) FROM codename_migrations.goose_db_version)")
		if got := history(); !maps.Equal(got, partial) || queued() {
			t.Fatalf("a refused expand changed the schema: %v", got)
		}
	}

	for range 2 {
		require(t, expand(dsns["migrator"]))
		if got := history(); !maps.Equal(got, embedded) || !queued() {
			t.Fatalf("expand recorded %v; want %v", got, embedded)
		}
	}

	gooseDSN, err := local.GooseDSN(dsns["migrator"], string(postgres.Migrator))
	require(t, err)
	session, err := pgx.Connect(ctx, gooseDSN)
	require(t, err)
	var role, gooseBound, executorBound string
	err = session.QueryRow(ctx, "SELECT current_user, current_setting('lock_timeout')").Scan(&role, &gooseBound)
	require(t, errors.Join(err, session.Close(ctx)))
	lock, err := postgres.LockMigrations(ctx, dsns["migrator"])
	require(t, err)
	err = lock.Pool().QueryRow(ctx, "SELECT current_setting('lock_timeout')").Scan(&executorBound)
	lock.Close(ctx)
	require(t, err)
	if role != string(postgres.Migrator) || gooseBound != ports.MigrationLockTimeout || executorBound != ports.MigrationLockTimeout {
		t.Fatalf("migration sessions: goose as %s waits %s, the executor waits %s", role, gooseBound, executorBound)
	}
}
