//go:build integration

package roles_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	orgA = "00000000-0000-4000-8000-00000000000a"
	orgB = "00000000-0000-4000-8000-00000000000b"
)

func TestGatewayDatabaseBoundary(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	exec(t, ctx, admin, strings.ReplaceAll(source(t, "../../../db/roles.sql"), `:"DBNAME"`, "codename_test"))
	exec(t, ctx, admin, "REVOKE CONNECT,TEMP ON DATABASE codename_test FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC")
	createRole := func(role string) string {
		t.Helper()
		password := rand.Text()
		login := pgx.Identifier{"r2d_" + role}.Sanitize()
		base := pgx.Identifier{"codename_" + role}.Sanitize()
		exec(t, ctx, admin, "CREATE ROLE "+login+" LOGIN NOINHERIT PASSWORD '"+password+"'; "+
			"GRANT "+base+" TO "+login+" WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE codename_test TO "+login)
		address, err := url.Parse(dsn)
		must(t, err)
		address.User = url.UserPassword("r2d_"+role, password)
		return address.String()
	}
	migratorDSN, gatewayDSN := createRole("migrator"), createRole("gateway")
	migrator := connect(t, ctx, migratorDSN)
	exec(t, ctx, migrator, "SET ROLE codename_migrator")
	migration, _, found := strings.Cut(source(t, "../../../db/migrations/0001_init.sql"), "-- +goose Down")
	if !found {
		t.Fatal("missing migration boundary")
	}
	exec(t, ctx, migrator, migration)
	exec(t, ctx, admin, `INSERT INTO codename.installations (id,access_profile,isolation_profile,management_origin)
		VALUES ('00000000-0000-4000-8000-000000000001','local','standard','https://admin.example.test');
		INSERT INTO codename.organizations (id,installation_id,name)
		VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-000000000001','org-a'),
		       ('00000000-0000-4000-8000-00000000000b','00000000-0000-4000-8000-000000000001','org-b')`)
	store, err := postgres.Open(ctx, gatewayDSN, postgres.Gateway, 1)
	must(t, err)
	defer store.Close()
	id, err := work.ParseID(orgA)
	must(t, err)
	must(t, store.InsertReceipt(ctx, id, []byte("untrusted receipt")))
	gateway := connect(t, ctx, gatewayDSN)
	exec(t, ctx, gateway, "SET ROLE codename_gateway")
	exec(t, ctx, gateway, "SET search_path=pg_catalog,codename,pg_temp")
	assertGatewayDenied(t, ctx, gateway)
	var pending int
	must(t, admin.QueryRow(ctx, "SELECT count(*) FROM codename.receipt_inbox WHERE org_id=$1 AND processed_at IS NULL", orgA).Scan(&pending))
	if pending != 1 {
		t.Fatalf("pending receipt count = %d", pending)
	}
	must(t, gateway.Close(ctx))
	must(t, migrator.Close(ctx))
	store.Close()
	idlePostgresRSS(t, ctx, admin)
}

func assertGatewayDenied(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	assertDenied := func(err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatalf("expected insufficient privilege: %v", err)
		}
	}
	for _, statement := range []string{
		"SELECT * FROM operations", "INSERT INTO operations DEFAULT VALUES",
		"UPDATE operations SET phase='Held'", "DELETE FROM operations",
		"SELECT * FROM revocations", "INSERT INTO revocations DEFAULT VALUES",
		"SELECT * FROM receipt_inbox", "UPDATE receipt_inbox SET processed_at=now()", "DELETE FROM receipt_inbox",
		"SELECT * FROM codename_queue.river_job",
	} {
		_, err := conn.Exec(ctx, statement)
		assertDenied(err)
	}
	assertDenied(pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", orgA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO receipt_inbox (org_id,frame) VALUES ($1,$2)", orgB, []byte{1})
		return err
	}))
}

func idlePostgresRSS(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	var peak int64
	exec(t, ctx, admin, "SELECT pg_sleep(2)")
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	for range 5 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
		peak = max(peak, postgresRSS(t, ctx, admin))
	}
	t.Logf("QR-11 PostgreSQL idle VmRSS peak: %.2f MiB (%d KiB)", float64(peak)/1024, peak)
	if peak == 0 || peak > 256<<10 {
		t.Fatal("PostgreSQL idle RSS outside the QR-11 budget")
	}
}

func postgresRSS(t *testing.T, ctx context.Context, admin *pgx.Conn) int64 {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT pg_read_file('/proc/' || process.pid || '/status', 0, 8192, true)
		FROM pg_ls_dir('/proc') AS process(pid)
		WHERE process.pid ~ '^[0-9]+$'
		  AND pg_read_file('/proc/' || process.pid || '/comm', 0, 64, true) = E'postgres\n'`)
	must(t, err)
	defer rows.Close()
	var total int64
	for rows.Next() {
		var status *string
		must(t, rows.Scan(&status))
		if status == nil {
			continue
		}
		for _, line := range strings.Split(*status, "\n") {
			if value, found := strings.CutPrefix(line, "VmRSS:"); found {
				kib, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(value, "kB")), 10, 64)
				must(t, err)
				total += kib
				break
			}
		}
	}
	must(t, rows.Err())
	return total
}

func connect(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	return conn
}

func source(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	return string(data)
}

func exec(t *testing.T, ctx context.Context, conn *pgx.Conn, sql string) {
	t.Helper()
	_, err := conn.Exec(ctx, sql)
	must(t, err)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
