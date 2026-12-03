//go:build integration

package testkit

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// BackupLogin provisions the dedicated login after roles.sql creates its base role.
func BackupLogin(t testing.TB, ctx context.Context, admin *pgx.Conn, adminDSN string) string {
	t.Helper()
	config, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	database := pgx.Identifier{admin.Config().Database}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE ROLE backup_login LOGIN NOINHERIT PASSWORD '"+password+"'; "+
		"GRANT codename_backup TO backup_login WITH INHERIT FALSE, SET TRUE; "+
		"GRANT CONNECT ON DATABASE "+database+" TO backup_login")
	if err != nil {
		t.Fatal("cannot provision PostgreSQL backup fixture login")
	}
	config.User = url.UserPassword("backup_login", password)
	return config.String()
}

// PostgresRoleSQL returns the blueprint phases for the target database.
func PostgresRoleSQL(t testing.TB, dbDir, database string, newInstall bool) string {
	t.Helper()
	paths := []string{"roles.sql", "database-access.sql"}
	if newInstall {
		paths = append(paths, "new-install-schemas.sql")
	}
	var sql strings.Builder
	for _, path := range paths {
		raw, err := os.ReadFile(filepath.Join(dbDir, path))
		if err != nil {
			t.Fatal(err)
		}
		sql.Write(raw)
		sql.WriteByte('\n')
	}
	return strings.ReplaceAll(sql.String(), `:"DBNAME"`, pgx.Identifier{database}.Sanitize())
}
