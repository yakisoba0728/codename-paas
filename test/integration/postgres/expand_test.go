//go:build integration

package postgres_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

// R6DV-008, 12 §4.4: the candidate's migration executor runs as the migrator,
// gives up instead of waiting for another run inside PostgreSQL, refuses a
// schema outside its embedded migrations before any DDL and leaves every
// migration recorded once.
func TestPostgresExpandSchema(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	goose := os.Getenv("CN_TEST_GOOSE")
	expand := func(dsn string) error { return bootstrap.ExpandSchema(ctx, dsn, goose) }
	history := func() map[int64]int {
		t.Helper()
		recorded := map[int64]int{}
		var exists bool
		require(t, admin.QueryRow(ctx, "SELECT to_regclass('codename_migrations.goose_db_version') IS NOT NULL").Scan(&exists))
		if !exists {
			return recorded
		}
		rows, err := admin.Query(ctx, "SELECT version_id FROM codename_migrations.goose_db_version WHERE version_id > 0 AND is_applied")
		require(t, err)
		versions, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		require(t, err)
		for _, version := range versions {
			recorded[version]++
		}
		return recorded
	}
	queued := func() bool {
		t.Helper()
		var exists bool
		require(t, admin.QueryRow(ctx, "SELECT to_regclass('codename_queue.river_job') IS NOT NULL").Scan(&exists))
		return exists
	}
	names, err := filepath.Glob(filepath.Join(root, "db/migrations/*.sql"))
	require(t, err)
	embedded, partial := map[int64]int{}, map[int64]int{}
	for _, name := range names {
		prefix, _, _ := strings.Cut(filepath.Base(name), "_")
		version, err := strconv.ParseInt(prefix, 10, 64)
		require(t, err)
		embedded[version] = 1
		if version <= 6 {
			partial[version] = 1
		}
	}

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
}
