//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

var roles = []string{"migrator", "api", "worker", "gateway", "signer", "recovery"}

func TestPostgresMigrations(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	checkRoundTrip(t, ctx, admin, root, dsns["migrator"])
	runBoundaries(t, ctx, admin, dsns)
	checkRegistry(t, ctx, admin)
	checkAdapter(t, ctx, root, dsns)
}

func provision(t *testing.T, ctx context.Context, admin *pgx.Conn, adminDSN string) map[string]string {
	t.Helper()
	var version int
	require(t, admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version))
	if version != 180007 {
		t.Fatalf("PostgreSQL version = %d; want 180007", version)
	}
	conn, err := url.Parse(adminDSN)
	require(t, err)
	database := pgx.Identifier{admin.Config().Database}.Sanitize()
	sql := read(t, "../../../db/roles.sql")
	execute(t, ctx, admin, strings.ReplaceAll(sql, `:"DBNAME"`, database))
	execute(t, ctx, admin, "REVOKE CONNECT, TEMP ON DATABASE "+database+" FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC;")

	dsns := make(map[string]string, len(roles))
	for _, role := range roles {
		login := pgx.Identifier{role + "_login"}.Sanitize()
		base := pgx.Identifier{"codename_" + role}.Sanitize()
		password := rand.Text()
		execute(t, ctx, admin, fmt.Sprintf(
			"CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s'; GRANT %s TO %s WITH INHERIT FALSE, SET TRUE; "+
				"GRANT CONNECT ON DATABASE %s TO %s; ALTER ROLE %s IN DATABASE %s SET search_path TO pg_catalog,codename;",
			login, password, base, login, database, login, login, database,
		))
		dsn := *conn
		dsn.User = url.UserPassword(role+"_login", password)
		dsns[role] = dsn.String()
	}
	return dsns
}

func checkRoundTrip(t *testing.T, ctx context.Context, admin *pgx.Conn, root, migratorDSN string) {
	t.Helper()
	dsn, err := url.Parse(migratorDSN)
	require(t, err)
	params := dsn.Query()
	params.Set("options", "-crole=codename_migrator")
	dsn.RawQuery = params.Encode()
	work := t.TempDir()
	envfile := filepath.Join(work, "goose.env")
	require(t, os.WriteFile(envfile, []byte("GOOSE_DRIVER=postgres\nGOOSE_DBSTRING="+dsn.String()+"\n"), 0600))
	const catalog = `
		SELECT count(*),
		       count(*) FILTER (WHERE NOT (relrowsecurity AND relforcerowsecurity)
		                        OR pg_get_userbyid(relowner) <> 'codename_migrator')
		FROM pg_class JOIN pg_namespace ON pg_namespace.oid = relnamespace
		WHERE nspname = 'codename' AND relkind = 'r'`
	var counts [3][2]int
	for i, step := range []string{"up", "down", "up"} {
		run(t, ctx, root, os.Getenv("CN_TEST_GOOSE"), "-env", envfile, "-dir", "db/migrations",
			"-table", "codename_migrations.goose_db_version", "-timeout", "30s", step)
		require(t, admin.QueryRow(ctx, catalog).Scan(&counts[i][0], &counts[i][1]))
	}
	if counts[0][0] == 0 || counts[0][1] != 0 || counts[1] != [2]int{} || counts[2] != counts[0] {
		t.Fatalf("unexpected migration catalog counts: %v", counts)
	}
	t.Logf("PostgreSQL 18.7 Up/Down/Up: %d → %d → %d", counts[0][0], counts[1][0], counts[2][0])
}

func runBoundaries(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string) {
	t.Helper()
	seed := read(t, "testdata/seed.sql")
	start, value, found := strings.Cut(seed, "\n\\set d32 '''\\\\x")
	digest, rest, terminated := strings.Cut(value, "'''\n")
	if !found || !terminated || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		t.Fatal("invalid d32 fixture directive")
	}
	execute(t, ctx, admin, start+"\n"+strings.ReplaceAll(rest, ":d32", "decode('"+digest+"', 'hex')"))

	groups := strings.Split(read(t, "testdata/db-boundaries.sql"), "\n\\connect - ")
	execute(t, ctx, admin, groups[0])
	for _, group := range groups[1:] {
		login, statements, _ := strings.Cut(group, "\n")
		role := strings.TrimSuffix(login, "_login")
		dsn := dsns[role]
		if dsn == "" || login != role+"_login" || role == "migrator" {
			t.Fatalf("invalid fixture login %q", login)
		}
		session := connect(t, ctx, dsn)
		execute(t, ctx, session, statements)
		require(t, session.Close(ctx))
	}
	t.Log("D-059 actual role logins passed")
}

func checkRegistry(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, read(t, "testdata/db-registry.sql"))
	require(t, err)
	defer rows.Close()
	var actual strings.Builder
	for rows.Next() {
		var relation, path, acl string
		require(t, rows.Scan(&relation, &path, &acl))
		fmt.Fprintf(&actual, "%s|%s|%s\n", relation, path, acl)
	}
	require(t, rows.Err())
	if actual.String() != read(t, "testdata/db-registry.tsv") {
		t.Fatal("rights registry differs from the live catalog")
	}
	t.Log("catalog rights registry matches")
}

func checkAdapter(t *testing.T, ctx context.Context, root string, dsns map[string]string) {
	t.Helper()
	roleDSNs := make(map[string]string, len(dsns))
	for _, role := range roles[1:] {
		roleDSNs["codename_"+role] = dsns[role]
	}
	data, err := json.Marshal(roleDSNs)
	require(t, err)
	config := filepath.Join(t.TempDir(), "roles.json")
	require(t, os.WriteFile(config, data, 0600))
	run(t, ctx, root, os.Getenv("CN_TEST_PG_ADAPTER_BINARY"), "-test.v",
		"-test.coverprofile="+os.Getenv("CN_TEST_PG_COVERPROFILE"), "-postgres-fixture="+config)
}

func connect(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("fixture login failed")
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := conn.Close(bounded); err != nil {
			t.Error("fixture logout failed")
		}
	})
	return conn
}

func execute(t *testing.T, ctx context.Context, conn *pgx.Conn, sql string) {
	t.Helper()
	_, err := conn.PgConn().Exec(ctx, sql).ReadAll()
	require(t, err)
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require(t, err)
	return string(data)
}

func run(t *testing.T, ctx context.Context, root, program string, args ...string) {
	t.Helper()
	binary, err := execargv.Approve(execargv.Policy{
		Path: program, Directory: root, Timeout: time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(candidate []string) bool { return slices.Equal(candidate, args) },
	})
	require(t, err)
	output, err := binary.Run(ctx, nil, args...)
	require(t, err)
	t.Log(strings.TrimSpace(string(output.Stdout) + string(output.Stderr)))
}

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
