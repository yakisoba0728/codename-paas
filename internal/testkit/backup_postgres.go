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
	root, err := os.OpenRoot(dbDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var sql strings.Builder
	for _, path := range paths {
		raw, err := root.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		source := string(raw)
		if path == "database-access.sql" {
			source = postgresAccessSQL(t, source, database)
		}
		sql.WriteString(source)
		sql.WriteByte('\n')
	}
	return strings.ReplaceAll(sql.String(), `:"DBNAME"`, pgx.Identifier{database}.Sanitize())
}

// postgresAccessSQL translates the blueprint's psql conditional for the pgx fixtures.
func postgresAccessSQL(t testing.TB, source, database string) string {
	t.Helper()
	guard, rest, found := strings.Cut(source, "\n\\gset\n\\if :codename_can_prepare\n")
	if !found {
		if strings.Contains(source, "\n\\") {
			t.Fatal("unexpected database-access psql directives")
		}
		return source
	}
	body, denied, found := strings.Cut(rest, "\n\\else\n")
	denied, tail, ended := strings.Cut(denied, "\n\\endif")
	if !found || !ended || strings.TrimSpace(tail) != "" {
		t.Fatal("unexpected database-access conditional")
	}
	guard = strings.ReplaceAll(guard, `:'DBNAME'`, "'"+strings.ReplaceAll(database, "'", "''")+"'")
	guard = strings.Replace(guard, " AS codename_can_prepare", " INTO can_prepare", 1)
	body = strings.TrimSuffix(strings.TrimPrefix(body, "BEGIN;\n"), "\nCOMMIT;")
	failure, end, found := strings.Cut(denied, "BEGIN\n")
	if !found || strings.TrimSpace(failure) != "DO $access$" {
		t.Fatal("unexpected database-access refusal")
	}
	end, _, found = strings.Cut(end, "\nEND")
	if !found {
		t.Fatal("missing database-access refusal")
	}
	return "DO $fixture$ DECLARE can_prepare boolean; BEGIN\n" + guard +
		";\nIF can_prepare IS DISTINCT FROM true THEN\n" + end + "\nEND IF; END $fixture$;\n" + body
}

// PostgresMigrationUp locates one migration by its stable name across branch renumbering.
func PostgresMigrationUp(t testing.TB, migrations, name string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(migrations, "*_"+name+".sql"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected one migration named %s: %v", name, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	up, _, found := strings.Cut(string(raw), "-- +goose Down")
	if !found {
		t.Fatal("missing migration delimiter")
	}
	return up
}
