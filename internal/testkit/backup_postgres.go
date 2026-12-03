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
		if path == "database-access.sql" {
			raw = []byte(databaseAccessForPGX(t, string(raw), database))
		}
		sql.Write(raw)
		sql.WriteByte('\n')
	}
	return strings.ReplaceAll(sql.String(), `:"DBNAME"`, pgx.Identifier{database}.Sanitize())
}

// Translate the blueprint's psql authorization conditional for fixtures that connect with pgx.
func databaseAccessForPGX(t testing.TB, source, database string) string {
	t.Helper()
	condition, body, conditional := strings.Cut(source, "\n\\gset\n\\if :codename_can_prepare\nBEGIN;\n")
	grants, alternative, transaction := strings.Cut(body, "\nCOMMIT;\n\\else\n")
	denied, ending, complete := strings.Cut(alternative, "\nEND\n$access$;\n\\endif")
	denied, block := strings.CutPrefix(denied, "DO $access$\nBEGIN\n")
	if !conditional || !transaction || !complete || !block || strings.TrimSpace(ending) != "" {
		t.Fatal("unexpected psql structure in database-access.sql")
	}
	literal := "'" + strings.ReplaceAll(database, "'", "''") + "'"
	condition = strings.ReplaceAll(condition, `:'DBNAME'`, literal)
	return "DO $access$\nBEGIN\nIF NOT coalesce((" + condition + "), false) THEN\n" +
		denied + "\nEND IF;\n" + grants + "\nEND\n$access$;"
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
