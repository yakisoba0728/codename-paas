//go:build integration

package backup_test

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestExternalBackupRolePreflight(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, adminDSN)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(t.Context()) })
	_, err = admin.Exec(ctx, "CREATE ROLE external_installer LOGIN CREATEROLE NOBYPASSRLS PASSWORD 'fixture-only'")
	must(t, err)
	restricted, err := url.Parse(adminDSN)
	must(t, err)
	restricted.User = url.UserPassword("external_installer", "fixture-only")
	path := filepath.Join(t.TempDir(), "pg-dsn")
	for _, item := range []struct {
		name, dsn, message string
		exit               int
	}{
		{"cannot-create-bypassrls", restricted.String(), "cannot create the BYPASSRLS backup role", 1},
		{"can-create-bypassrls", adminDSN, "external PostgreSQL 18 role preflight passed", 0},
	} {
		t.Run(item.name, func(t *testing.T) {
			must(t, os.WriteFile(path, []byte(item.dsn), 0o600))
			var output bytes.Buffer
			exit := bootstrap.Run(ctx, []string{"install", "preflight", "--external-dsn-file", path}, &output)
			if exit != item.exit || !strings.Contains(output.String(), item.message) {
				t.Fatalf("unexpected preflight result %d: %s", exit, output.String())
			}
			t.Log(strings.TrimSpace(output.String()))
		})
	}
	var roles int
	must(t, admin.QueryRow(ctx, "SELECT count(*) FROM pg_roles WHERE starts_with(rolname, 'codename_backup_preflight_')").Scan(&roles))
	if roles != 0 {
		t.Fatalf("preflight left %d probe roles", roles)
	}
	t.Log("role-creation probe was rolled back")
}
