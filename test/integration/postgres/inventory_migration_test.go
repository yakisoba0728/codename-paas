//go:build integration

package postgres_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
)

func checkInventoryBackfill(t *testing.T, ctx context.Context, admin *pgx.Conn, root, migratorDSN string) {
	t.Helper()
	envfile := migrationEnv(t, migratorDSN, "codename_migrator")
	migrate := func(args ...string) {
		t.Helper()
		run(t, ctx, os.Getenv("CN_TEST_GOOSE"), append([]string{"-env", envfile, "-dir", filepath.Join(root, "db/migrations"),
			"-table", "codename_migrations.goose_db_version", "-timeout", "30s"}, args...)...)
	}
	version := migrationVersion(t, root, "_kubernetes_node_inventory.sql")
	migrate("down-to", strconv.FormatInt(version-1, 10))
	execute(t, ctx, admin, `
INSERT INTO codename.installations (id, access_profile, isolation_profile, management_origin)
  VALUES ('00000000-0000-4000-8000-000000000001','local','standard','https://admin.example.test');
INSERT INTO codename.organizations (id, installation_id, name) VALUES
  ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-000000000001','org-a'),
  ('00000000-0000-4000-8000-00000000000b','00000000-0000-4000-8000-000000000001','org-b'),
  ('00000000-0000-4000-8000-00000000000c','00000000-0000-4000-8000-000000000001','org-c');
INSERT INTO codename.clusters (org_id, id, name, distribution) VALUES
  ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a1','k3s-a','k3s'),
  ('00000000-0000-4000-8000-00000000000b','00000000-0000-4000-8000-0000000000b1','k3s-b','k3s');
INSERT INTO codename.dispatch_organizations (org_id, installation_id, next_check_at)
  VALUES ('00000000-0000-4000-8000-00000000000b','00000000-0000-4000-8000-000000000001', '2035-01-01 UTC');`)
	for _, step := range []string{"first", "after rollback"} {
		if step == "after rollback" {
			migrate("down")
		}
		migrate("up-to", strconv.FormatInt(version, 10))
		var dispatch, expected, policies int
		require(t, admin.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE
			org_id = '00000000-0000-4000-8000-00000000000a' OR
			(org_id = '00000000-0000-4000-8000-00000000000b' AND next_check_at = '2035-01-01 UTC'))
			FROM codename.dispatch_organizations`).Scan(&dispatch, &expected))
		require(t, admin.QueryRow(ctx, `SELECT count(*) FROM pg_policies
			WHERE schemaname = 'codename' AND policyname LIKE 'inventory_migration_%'`).Scan(&policies))
		if dispatch != 2 || expected != 2 || policies != 0 {
			t.Fatalf("%s: got %d dispatch rows, %d expected rows, and %d temporary policies", step, dispatch, expected, policies)
		}
	}
	execute(t, ctx, admin, "TRUNCATE codename.installations CASCADE")
	migrate("up")
}
