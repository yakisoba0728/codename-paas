//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

var expandDriver = flag.Bool("postgres-expand-driver", false, "run the migration executor that TestPostgresExpandLeftSession kills")

type expandDriverInput struct {
	DSN, Goose string
}

// leftSessionCase blocks the migration after upTo with a transaction that holds lock, kills the executor
// while goose's backend waits for that lock, and ends the backend's statement with release.
type leftSessionCase struct {
	name, upTo, lock string
	release          func(t *testing.T, ctx context.Context, holder, admin *pgx.Conn, backend int32)
	settled          func(t *testing.T, ctx context.Context, admin *pgx.Conn)
}

// FV-R6D-002 (A36): goose's backend outlives a migration executor that is killed while the backend
// waits for a lock inside a migration. The next run reports the run in progress, without DDL and
// without waiting behind the backend, and names the backend. Once the backend's statement has ended,
// the run converges with every migration recorded once: after a regular migration that the backend
// rolled back, after a concurrent index build that it finished and after one that it left INVALID.
func TestPostgresExpandLeftSession(t *testing.T) {
	if *expandDriver {
		driveExpand(t)
		return
	}
	executable := privateTestExecutable(t)
	for _, test := range []leftSessionCase{
		{name: "RegularDDL", upTo: "6", lock: "LOCK TABLE codename.decision_replays IN ACCESS SHARE MODE",
			release: func(t *testing.T, ctx context.Context, holder, _ *pgx.Conn, _ int32) {
				execute(t, ctx, holder, "ROLLBACK")
			},
			settled: func(t *testing.T, ctx context.Context, admin *pgx.Conn) {
				var columns int
				require(t, admin.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_attribute WHERE attrelid = 'codename.decision_replays'::regclass
					AND attname = 'result_generation' AND NOT attisdropped`).Scan(&columns))
				if columns != 0 {
					t.Fatal("the left backend's migration was not rolled back")
				}
			}},
		{name: "ConcurrentIndexFinished", upTo: "72", lock: "LOCK TABLE codename.audit_events IN ROW EXCLUSIVE MODE",
			release: func(t *testing.T, ctx context.Context, holder, _ *pgx.Conn, _ int32) {
				execute(t, ctx, holder, "COMMIT")
			},
			settled: func(t *testing.T, ctx context.Context, admin *pgx.Conn) {
				requireOperationIndex(t, ctx, admin, "valid")
			}},
		{name: "ConcurrentIndexCancelled", upTo: "72", lock: "LOCK TABLE codename.audit_events IN ROW EXCLUSIVE MODE",
			release: func(t *testing.T, ctx context.Context, holder, admin *pgx.Conn, backend int32) {
				var cancelled bool
				require(t, admin.QueryRow(ctx, "SELECT pg_cancel_backend($1)", backend).Scan(&cancelled))
				if !cancelled {
					t.Fatal("the left backend could not be cancelled")
				}
				awaitMigratorBackends(t, ctx, admin, nil)
				execute(t, ctx, holder, "ROLLBACK")
			},
			settled: func(t *testing.T, ctx context.Context, admin *pgx.Conn) {
				requireOperationIndex(t, ctx, admin, "invalid")
			}},
	} {
		t.Run(test.name, func(t *testing.T) { checkLeftSession(t, executable, test) })
	}
}

func checkLeftSession(t *testing.T, executable string, test leftSessionCase) {
	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	goose := os.Getenv("CN_TEST_GOOSE")
	run(t, ctx, goose, "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"), "-dir", filepath.Join(root, "db/migrations"),
		"-table", "codename_migrations.goose_db_version", "up-to", test.upTo)
	before := migrationHistory(t, ctx, admin)

	holder := connect(t, ctx, adminDSN)
	execute(t, ctx, holder, "BEGIN")
	execute(t, ctx, holder, test.lock)
	backend := killExpandWhileWaiting(t, ctx, admin, holder, executable, dsns["migrator"], goose)
	awaitMigratorBackends(t, ctx, admin, []int32{backend})

	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	started := time.Now()
	err = bootstrap.ExpandSchema(bounded, dsns["migrator"], goose)
	cancel()
	if !errors.Is(err, ports.ErrMigrationBusy) || !strings.Contains(err.Error(), "["+strconv.Itoa(int(backend))+"]") ||
		time.Since(started) > 10*time.Second {
		t.Fatalf("the run beside the left backend %d (%s): %v", backend, time.Since(started), err)
	}
	if got := migrationHistory(t, ctx, admin); !maps.Equal(got, before) {
		t.Fatalf("the run beside the left backend changed the history to %v", got)
	}
	awaitMigratorBackends(t, ctx, admin, []int32{backend})

	test.release(t, ctx, holder, admin, backend)
	awaitMigratorBackends(t, ctx, admin, nil)
	if got := migrationHistory(t, ctx, admin); !maps.Equal(got, before) {
		t.Fatalf("the left backend recorded %v", got)
	}
	test.settled(t, ctx, admin)

	require(t, bootstrap.ExpandSchema(ctx, dsns["migrator"], goose))
	if got, want := migrationHistory(t, ctx, admin), embeddedHistory(t, root, 0); !maps.Equal(got, want) {
		t.Fatalf("the run after the left backend recorded %v; want %v", got, want)
	}
	if test.upTo == "72" {
		requireOperationIndex(t, ctx, admin, "valid")
	}
}

// killExpandWhileWaiting runs the migration executor in a driver process and kills the driver, and with it
// goose, once goose's backend waits for holder's lock. It returns that backend, which the kill leaves behind.
func killExpandWhileWaiting(t *testing.T, ctx context.Context, admin, holder *pgx.Conn, executable, dsn, goose string) int32 {
	t.Helper()
	args := []string{"-test.run=^TestPostgresExpandLeftSession$", "-postgres-expand-driver"}
	driver, err := execargv.Approve(execargv.Policy{
		Path: executable, Directory: filepath.Dir(executable), Timeout: 2 * time.Minute, MaxOutput: 1 << 16,
		AllowArgs: func(candidate []string) bool { return slices.Equal(candidate, args) },
	})
	require(t, err)
	input, err := json.Marshal(expandDriverInput{DSN: dsn, Goose: goose})
	require(t, err)
	process, wait, err := driver.Start(ctx, input, nil, args...)
	require(t, err)
	defer func() { _ = process.Kill() }()
	done := make(chan error, 1)
	go func() {
		_, err := wait()
		done <- err
	}()
	var backend int32
	for deadline := time.Now().Add(time.Minute); backend == 0; {
		select {
		case err := <-done:
			t.Fatalf("the migration executor ended before goose waited for the lock: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		err := admin.QueryRow(ctx, `SELECT pid FROM pg_catalog.pg_stat_activity WHERE usename = 'migrator_login'
			AND datname = pg_catalog.current_database() AND $1::int4 = ANY(pg_catalog.pg_blocking_pids(pid))`,
			holder.PgConn().PID()).Scan(&backend)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if backend == 0 && time.Now().After(deadline) {
			t.Fatal("goose never waited for the held lock")
		}
	}
	// Only the driver is killed, as when the upgrade tool dies: goose follows it by its parent-death signal.
	require(t, process.Kill())
	if err := <-done; !execargv.ExitedByKill(err) {
		t.Fatalf("the migration executor was not killed: %v", err)
	}
	return backend
}

// awaitMigratorBackends waits until the migrator login's backends in the database are exactly want.
func awaitMigratorBackends(t *testing.T, ctx context.Context, admin *pgx.Conn, want []int32) {
	t.Helper()
	var got []int32
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		rows, err := admin.Query(ctx, `SELECT pid FROM pg_catalog.pg_stat_activity WHERE usename = 'migrator_login'
			AND datname = pg_catalog.current_database() ORDER BY pid`)
		require(t, err)
		got, err = pgx.CollectRows(rows, pgx.RowTo[int32])
		require(t, err)
		if slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("migrator backends %v; want %v", got, want)
		}
	}
}

// requireOperationIndex checks migration 0073's index and that no renamed INVALID copy remains.
func requireOperationIndex(t *testing.T, ctx context.Context, admin *pgx.Conn, want string) {
	t.Helper()
	var state string
	require(t, admin.QueryRow(ctx, `SELECT coalesce((SELECT CASE WHEN indisvalid THEN 'valid' ELSE 'invalid' END
		FROM pg_catalog.pg_index WHERE indexrelid = pg_catalog.to_regclass('codename.audit_events_operation')), 'missing')
		|| CASE WHEN pg_catalog.to_regclass('codename.audit_events_operation_invalid') IS NULL THEN '' ELSE '+renamed' END`).Scan(&state))
	if state != want {
		t.Fatalf("index codename.audit_events_operation is %s; want %s", state, want)
	}
}

// migrationHistory counts goose's records of each applied migration version.
func migrationHistory(t *testing.T, ctx context.Context, admin *pgx.Conn) map[int64]int {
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

// embeddedHistory is the history of the migration files up to upTo, or of all of them when upTo is 0.
func embeddedHistory(t *testing.T, root string, upTo int64) map[int64]int {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(root, "db/migrations/*.sql"))
	require(t, err)
	history := map[int64]int{}
	for _, name := range names {
		prefix, _, _ := strings.Cut(filepath.Base(name), "_")
		version, err := strconv.ParseInt(prefix, 10, 64)
		require(t, err)
		if upTo == 0 || version <= upTo {
			history[version] = 1
		}
	}
	return history
}

// driveExpand is the migration executor that TestPostgresExpandLeftSession kills.
func driveExpand(t *testing.T) {
	var input expandDriverInput
	if json.NewDecoder(os.Stdin).Decode(&input) != nil {
		t.Fatal("invalid expand driver input")
	}
	t.Fatalf("the migration executor returned before it was killed: %v", bootstrap.ExpandSchema(t.Context(), input.DSN, input.Goose))
}

// privateTestExecutable copies the test binary into a private directory, which execargv approves.
func privateTestExecutable(t *testing.T) string {
	t.Helper()
	source, err := os.Executable()
	require(t, err)
	from, err := os.OpenRoot(filepath.Dir(source))
	require(t, err)
	defer func() { _ = from.Close() }()
	input, err := from.Open(filepath.Base(source))
	require(t, err)
	defer func() { _ = input.Close() }()
	dir, err := os.MkdirTemp("", "cn-pg-expand-")
	require(t, err)
	t.Cleanup(func() { require(t, os.RemoveAll(dir)) })
	to, err := os.OpenRoot(dir)
	require(t, err)
	defer func() { _ = to.Close() }()
	output, err := to.OpenFile("postgres.test", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	require(t, err)
	_, copyErr := io.Copy(output, input)
	require(t, errors.Join(copyErr, output.Close()))
	return filepath.Join(dir, "postgres.test")
}
