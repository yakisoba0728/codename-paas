//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var roles = []string{"migrator", "api", "worker", "gateway", "signer", "recovery", "backup"}

func TestPostgresMigrations(t *testing.T) {
	root, err := filepath.Abs("../../..")
	require(t, err)
	t.Run("APIProcessWithoutSecretFiles", func(t *testing.T) {
		ctx, admin, dsns := migratedPostgres(t)
		testAPIProcess(t, ctx, admin, root, dsns, false)
	})
	t.Run("WorkerProcessWithoutSecretFiles", func(t *testing.T) {
		ctx, admin, dsns := migratedPostgres(t)
		testWorkerWithoutSecretFiles(t, ctx, admin, root, dsns)
	})

	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	dsns := provision(t, ctx, admin, adminDSN)
	checkRoundTrip(t, ctx, admin, root, dsns)
	if !t.Run("OnlineIndexMigrations", func(t *testing.T) { checkOnlineIndexMigrations(t, ctx, admin, adminDSN, root, dsns) }) {
		t.FailNow()
	}
	if !t.Run("InventoryBackfill", func(t *testing.T) { checkInventoryBackfill(t, ctx, admin, root, dsns["migrator"]) }) {
		t.FailNow()
	}
	checkInvalidLoginRole(t, ctx, admin, dsns["api"])
	runBoundaries(t, ctx, admin, dsns)
	checkRegistry(t, ctx, admin)
	checkAdapter(t, ctx, dsns, adminDSN, "")
	// Lifecycle assertions expect the blueprint's fixture counts after adapter writes.
	execute(t, ctx, admin, "TRUNCATE codename.installations CASCADE; DROP SCHEMA qa4 CASCADE")
	runBoundaries(t, ctx, admin, dsns)
	runLifecycle(t, ctx, admin, dsns)
	runSQLFixture(t, ctx, admin, dsns, "migrated/db-round4.sql")
	t.Log("db-round4.sql passed")
	runSQLFixture(t, ctx, admin, dsns, "db-backup-acl.sql")
	t.Log("db-backup-acl.sql passed")
	t.Run("RestartOrdinals", func(t *testing.T) { testRestartOrdinals(t, ctx, admin, dsns) })
}

func migratedPostgres(t *testing.T) (context.Context, *pgx.Conn, map[string]string) {
	t.Helper()
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	envfile := migrationEnv(t, dsns["migrator"], "codename_migrator")
	migrationDir, err := filepath.Abs("../../../db/migrations")
	require(t, err)
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", envfile, "-dir", migrationDir,
		"-table", "codename_migrations.goose_db_version", "-timeout", "30s", "up"))
	checkRegistry(t, ctx, admin)
	return ctx, admin, dsns
}

func TestPostgresRoleRegistry(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	checkRoundTrip(t, ctx, admin, root, dsns)
	checkRegistry(t, ctx, admin)
	if os.Getenv("CN_TEST_PG_ADAPTER_BINARY") != "" {
		t.Run("ProviderAttempt", func(t *testing.T) {
			runSQLFixture(t, ctx, admin, dsns, "seed.sql")
			runAdapter(t, ctx, dsns, dsn, "-test.run=^TestProviderMaterialAcceptanceUsesApprovedStep$")
		})
	}
}

func TestProviderMaterialRecovery(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	options := []string{"-test.run=^TestProviderMaterialAcceptanceUsesApprovedStep$"}
	if evidence := os.Getenv("CN_TEST_PROVIDER_MUTATION_EVIDENCE"); evidence != "" {
		options = append(options, "-provider-mutation-evidence="+evidence)
	}
	runAdapter(t, ctx, dsns, dsn, options...)
}

func TestPostgresR2ReceiptBoundary(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	checkRoundTrip(t, ctx, admin, root, dsns)
	runBoundaries(t, ctx, admin, dsns)
	profile := filepath.Join(t.TempDir(), "full.out")
	const fullCoverage = "mode: atomic\n"
	require(t, os.WriteFile(profile, []byte(fullCoverage), 0600))
	t.Setenv("CN_TEST_PG_COVERPROFILE", profile)
	checkAdapter(t, ctx, dsns, dsn, "^TestWorkStoreInboxAndAcknowledgementDeadline$")
	if got := read(t, profile); got != fullCoverage {
		t.Fatal("receipt boundary replaced the full adapter coverage profile")
	}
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
	execute(t, ctx, admin, testkit.PostgresRoleSQL(t, "../../../db", admin.Config().Database, true))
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

func checkRoundTrip(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, dsns map[string]string) {
	t.Helper()
	envfile := migrationEnv(t, dsns["migrator"], "codename_migrator")
	migrate := func(envfile, timeout, action string) error {
		return runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", envfile, "-dir", filepath.Join(root, "db/migrations"),
			"-table", "codename_migrations.goose_db_version", "-timeout", timeout, action)
	}
	tx, err := admin.Begin(ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "CREATE SCHEMA codename")
	require(t, err)
	if err := migrate(envfile, "750ms", "up"); err == nil {
		t.Fatal("migration unexpectedly completed under a conflicting schema transaction")
	}
	require(t, tx.Rollback(ctx))
	var schemaAbsent bool
	require(t, admin.QueryRow(ctx, "SELECT to_regnamespace('codename') IS NULL").Scan(&schemaAbsent))
	if !schemaAbsent {
		t.Fatal("interrupted migration left a schema")
	}
	const catalog = `
		SELECT count(*),
		       count(*) FILTER (WHERE NOT (relrowsecurity AND relforcerowsecurity)
		                        OR pg_get_userbyid(relowner) <> 'codename_migrator')
		FROM pg_class JOIN pg_namespace ON pg_namespace.oid = relnamespace
		WHERE nspname = 'codename' AND relkind = 'r'`
	var counts [3][2]int
	for i, step := range []string{"up", "reset", "up"} {
		require(t, migrate(envfile, "30s", step))
		require(t, admin.QueryRow(ctx, catalog).Scan(&counts[i][0], &counts[i][1]))
		if step == "up" {
			checkBootstrapTokenRevocation(t, ctx, admin)
		}
		if i == 0 {
			runSQLFixture(t, ctx, admin, dsns, "seed.sql")
		}
	}
	if counts[0][0] == 0 || counts[0][1] != 0 || counts[1] != [2]int{} || counts[2] != counts[0] {
		t.Fatalf("unexpected migration catalog counts: %v", counts)
	}
	require(t, migrate(envfile, "30s", "up"))
	var organizations int
	require(t, admin.QueryRow(ctx, "SELECT count(*) FROM codename.organizations").Scan(&organizations))
	if organizations != 0 {
		t.Fatalf("migration reset retained %d fixture organizations", organizations)
	}
	apiEnvfile := migrationEnv(t, dsns["api"], "codename_api")
	if err := migrate(apiEnvfile, "30s", "reset"); err == nil {
		t.Fatal("API role ran a migration")
	}
	var after [2]int
	require(t, admin.QueryRow(ctx, catalog).Scan(&after[0], &after[1]))
	if after != counts[2] {
		t.Fatalf("API migration attempt changed the catalog: %v", after)
	}
	t.Logf("PostgreSQL 18.7 Up/Down/Up: %d → %d → %d", counts[0][0], counts[1][0], counts[2][0])
}

func migrationEnv(t *testing.T, rawDSN, role string) string {
	t.Helper()
	dsn, err := url.Parse(rawDSN)
	require(t, err)
	params := dsn.Query()
	params.Set("options", "-crole="+role)
	dsn.RawQuery = params.Encode()
	envfile := filepath.Join(t.TempDir(), "goose.env")
	require(t, os.WriteFile(envfile, []byte("GOOSE_DRIVER=postgres\nGOOSE_DBSTRING="+dsn.String()+"\n"), 0600))
	return envfile
}

func checkInvalidLoginRole(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string) {
	t.Helper()
	for _, attribute := range []string{"INHERIT", "BYPASSRLS"} {
		t.Run(attribute, func(t *testing.T) {
			execute(t, ctx, admin, "ALTER ROLE api_login "+attribute)
			defer execute(t, ctx, admin, "ALTER ROLE api_login NO"+attribute)
			store, err := postgres.Open(ctx, dsn, postgres.API, 1)
			if store != nil {
				store.Close()
			}
			if !errors.Is(err, postgres.ErrRoleConnection) {
				t.Fatalf("unexpected result for %s login role: %v", attribute, err)
			}
		})
	}
}

func checkRegistry(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, read(t, "testdata/migrated/db-registry.sql"))
	require(t, err)
	defer rows.Close()
	var actual strings.Builder
	for rows.Next() {
		var relation, path, acl string
		require(t, rows.Scan(&relation, &path, &acl))
		fmt.Fprintf(&actual, "%s|%s|%s\n", relation, path, acl)
	}
	require(t, rows.Err())
	expected := read(t, "testdata/migrated/db-registry.tsv")
	if actual.String() != expected {
		got, want := strings.Split(actual.String(), "\n"), strings.Split(expected, "\n")
		for _, line := range got {
			if !slices.Contains(want, line) {
				t.Logf("live registry: %s", line)
			}
		}
		for _, line := range want {
			if !slices.Contains(got, line) {
				t.Logf("expected registry: %s", line)
			}
		}
		t.Fatalf("rights registry rows: got %d, want %d", len(got), len(want))
	}
	t.Log("catalog rights registry matches")
}

func checkAdapter(t *testing.T, ctx context.Context, dsns map[string]string, adminDSN, only string) {
	t.Helper()
	var args []string
	if only != "" {
		args = append(args, "-test.run="+only)
	} else if profile := os.Getenv("CN_TEST_PG_COVERPROFILE"); profile != "" {
		args = append(args, "-test.coverprofile="+profile)
	}
	runAdapter(t, ctx, dsns, adminDSN, args...)
}

func runAdapter(t *testing.T, ctx context.Context, dsns map[string]string, adminDSN string, options ...string) {
	t.Helper()
	config := adapterRoleFile(t, dsns, adminDSN)
	args := append([]string{"-test.v", "-postgres-fixture=" + config}, options...)
	run(t, ctx, os.Getenv("CN_TEST_PG_ADAPTER_BINARY"), args...)
}

func adapterRoleFile(t *testing.T, dsns map[string]string, adminDSN string) string {
	t.Helper()
	roleDSNs := map[string]string{"test_admin": adminDSN}
	for _, role := range roles[1:] {
		if role != "backup" {
			roleDSNs["codename_"+role] = dsns[role]
		}
	}
	data, err := json.Marshal(roleDSNs)
	require(t, err)
	work := t.TempDir()
	config := filepath.Join(work, "roles.json")
	require(t, os.WriteFile(config, data, 0600))
	return config
}

func connect(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	return connectTraced(t, ctx, dsn, nil)
}

func connectTraced(t *testing.T, ctx context.Context, dsn string, tracer pgx.QueryTracer) *pgx.Conn {
	t.Helper()
	config, err := pgx.ParseConfig(dsn)
	require(t, err)
	config.Tracer = tracer
	config.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
		t.Log(notice.Message)
	}
	conn, err := pgx.ConnectConfig(ctx, config)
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

func run(t *testing.T, ctx context.Context, program string, args ...string) {
	t.Helper()
	require(t, runCommand(t, ctx, program, args...))
}

func runCommand(t *testing.T, ctx context.Context, program string, args ...string) error {
	t.Helper()
	binary, err := execargv.Approve(execargv.Policy{
		Path: program, Directory: filepath.Dir(program), Timeout: time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(candidate []string) bool { return slices.Equal(candidate, args) },
	})
	require(t, err)
	output, err := binary.Run(ctx, nil, args...)
	t.Log(strings.TrimSpace(string(output.Stdout) + string(output.Stderr)))
	return err
}

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
