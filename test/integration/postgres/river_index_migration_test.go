//go:build integration

package postgres_test

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	riverIndexSuffix = "_river_job_state_indexes.sql"
	// Advisory locks that hold goose after the build blocks of
	// river_job_state_indexes and queue.Migrate at the start of a state index build.
	riverGoosePause = "codename/test/river-goose-pause"
	riverBuildPause = "codename/test/river-build-pause"
)

// riverDefinitions are the state indexes that river_job_state_indexes and
// queue.Migrate both ensure.
var riverDefinitions = map[string]string{
	"codename_river_job_available": "CREATE INDEX codename_river_job_available ON codename_queue.river_job USING btree (queue, priority, scheduled_at, id) WHERE (state = 'available'::codename_queue.river_job_state)",
	"codename_river_job_scheduled": "CREATE INDEX codename_river_job_scheduled ON codename_queue.river_job USING btree (priority, scheduled_at, id) WHERE (state = ANY (ARRAY['retryable'::codename_queue.river_job_state, 'scheduled'::codename_queue.river_job_state]))",
	"codename_river_job_running":   "CREATE INDEX codename_river_job_running ON codename_queue.river_job USING btree (id) WHERE (state = 'running'::codename_queue.river_job_state)",
}

type riverIndex struct {
	oid        uint32
	valid      bool
	definition string
}

// TestRiverStateIndexMigration overlaps the goose migration
// river_job_state_indexes with queue.Migrate on a fresh installation. goose
// passes the build blocks while no River table exists and stops before the
// rest of the migration. queue.Migrate then installs River and stops at the
// start of its first state index build, holding the migrate lock. When goose
// goes on it must not record its version, because a later goose run would skip
// the step. The build is then interrupted, which leaves one invalid index and
// two missing ones. An open River write then holds the table: goose must give
// up on replacing the invalid index after the 5s lock timeout, without
// recording its version or touching the index, and print the index and how to
// retry. A River write queued behind it must go through while the first write
// is still open. Once that write commits, goose alone must build all three
// indexes and record the version without losing River jobs.
func TestRiverStateIndexMigration(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	envfile := migrationEnv(t, dsns["migrator"], "codename_migrator")
	gooseIn := func(dir string) func(string, ...string) error {
		return func(timeout string, args ...string) error {
			return runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), append([]string{"-env", envfile, "-dir", dir,
				"-table", "codename_migrations.goose_db_version", "-timeout", timeout}, args...)...)
		}
	}
	h := &indexHarness{ctx: ctx, admin: admin, adminDSN: adminDSN, root: root, goose: gooseIn(filepath.Join(root, "db/migrations"))}
	step := indexStep{suffix: riverIndexSuffix, version: migrationVersion(t, root, riverIndexSuffix)}
	version := strconv.FormatInt(step.version, 10)
	require(t, h.goose("60s", "up-to", strconv.FormatInt(step.version-1, 10)))
	migrator := riverMigratorPool(t, ctx, dsns["migrator"])

	paused := *h
	paused.goose = gooseIn(pausedRiverMigrations(t, root))
	pause := connect(t, ctx, adminDSN)
	execute(t, ctx, pause, "SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtextextended('"+riverGoosePause+"', 0))")
	overlapped := paused.background(t, "45s", "up-to", version)
	awaitAdvisoryWait(t, h, overlapped, riverGoosePause)
	if riverTable(t, h) {
		t.Fatal("River tables exist before queue.Migrate ran")
	}

	build := connect(t, ctx, adminDSN)
	holdRiverBuilds(t, h, build)
	building, cancel := context.WithCancel(ctx)
	defer cancel()
	migrated := make(chan error, 1)
	go func() { migrated <- queue.Migrate(building, migrator) }()
	awaitAdvisoryWait(t, h, migrated, "CREATE INDEX CONCURRENTLY")
	if !riverTable(t, h) {
		t.Fatal("queue.Migrate reached a state index build without River tables")
	}
	execute(t, ctx, pause, "SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtextextended('"+riverGoosePause+"', 0))")
	err = <-overlapped
	if rows := h.versionRows(t, step); err == nil || rows != 0 {
		t.Fatalf("goose recorded %d version rows (%v) with River state indexes %v while queue.Migrate was building them",
			rows, err, riverIndexes(t, h))
	}
	h.requireRefusal(t, step, "pg_catalog.string_agg", "55P03", "queue.Migrate or another goose run", retryAdvice)

	reader, blocker := holdRiverReader(t, h)
	execute(t, ctx, build, "SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtextextended('"+riverBuildPause+"', 0))")
	h.awaitMigrationWait(t, migrated, blocker)
	cancel()
	if err := <-migrated; err == nil {
		t.Fatal("queue.Migrate completed while a reader held its state index build")
	}
	h.awaitMigrationIdle(t)
	require(t, reader.Commit(ctx))
	execute(t, ctx, admin, "DROP EVENT TRIGGER codename_test_hold_river_build; DROP FUNCTION public.codename_test_hold_river_build()")
	interrupted := riverIndexes(t, h)
	if available, ok := interrupted["codename_river_job_available"]; len(interrupted) != 1 || !ok || available.valid {
		t.Fatalf("the interrupted build left %v; want only an invalid codename_river_job_available", interrupted)
	}
	h.requireRefusal(t, step, "pg_catalog.string_agg", "55000", "codename_queue.codename_river_job_available",
		"codename_queue.codename_river_job_scheduled", "codename_queue.codename_river_job_running", retryAdvice)

	rows, err := admin.Query(ctx, `INSERT INTO codename_queue.river_job (kind, max_attempts, args)
		SELECT 'fixture.before', 1, jsonb_build_object('n', g) FROM generate_series(1, 3) g RETURNING id`)
	require(t, err)
	jobs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	require(t, err)

	open, err := connect(t, ctx, adminDSN).Begin(ctx)
	require(t, err)
	var openJob int64
	var holder int32
	require(t, open.QueryRow(ctx, `INSERT INTO codename_queue.river_job (kind, max_attempts, args)
		VALUES ('fixture.open', 1, '{}') RETURNING id, pg_catalog.pg_backend_pid()`).Scan(&openJob, &holder))
	started := time.Now()
	timedOut := h.background(t, "30s", "up-to", version)
	h.awaitMigrationWait(t, timedOut, holder)
	follower := connect(t, ctx, adminDSN)
	var queuedPID int32
	require(t, follower.QueryRow(ctx, "SELECT pg_catalog.pg_backend_pid()").Scan(&queuedPID))
	var queuedJob int64
	queued, finished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(finished)
		queued <- follower.QueryRow(ctx, `INSERT INTO codename_queue.river_job (kind, max_attempts, args)
			VALUES ('fixture.queued', 1, '{}') RETURNING id`).Scan(&queuedJob)
	}()
	t.Cleanup(func() { <-finished })
	h.awaitBackendWait(t, queuedPID)
	err = <-timedOut
	waited := time.Since(started)
	if err == nil || waited < 4*time.Second || waited > 15*time.Second {
		t.Fatalf("goose ended after %s (%v) behind an open River write; the 5s lock timeout must end its wait",
			waited.Round(time.Millisecond), err)
	}
	select {
	case err := <-queued:
		require(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the River write queued behind goose did not go through while the first write stayed open")
	}
	if rows, after := h.versionRows(t, step), riverIndexes(t, h); rows != 0 || !maps.Equal(after, interrupted) {
		t.Fatalf("goose recorded %d version rows or changed the state indexes %v → %v behind an open River write",
			rows, interrupted, after)
	}
	h.requireRefusal(t, step, "CREATE INDEX codename_river_job_available", "55P03",
		"could not build River state index codename_queue.codename_river_job_available", "lock_timeout 5s", retryAdvice,
		"run queue.Migrate first")
	require(t, open.Commit(ctx))
	jobs = append(jobs, openJob, queuedJob)
	t.Logf("goose gave up after %s behind an open River write; the write queued behind it went through", waited.Round(time.Millisecond))

	require(t, h.goose("30s", "up-to", version))
	if rows := h.versionRows(t, step); rows != 1 {
		t.Fatalf("goose recorded %d version rows after building the state indexes, want 1", rows)
	}
	built := riverIndexes(t, h)
	for name, definition := range riverDefinitions {
		if index := built[name]; !index.valid || index.definition != definition {
			t.Fatalf("index %s after goose: %+v, want the valid definition %q", name, index, definition)
		}
	}
	if built["codename_river_job_available"].oid == interrupted["codename_river_job_available"].oid {
		t.Fatal("goose kept the invalid codename_river_job_available")
	}
	var kept int
	require(t, admin.QueryRow(ctx, "SELECT count(*) FROM codename_queue.river_job WHERE id = ANY($1)", jobs).Scan(&kept))
	if kept != len(jobs) {
		t.Fatalf("%d of the %d River jobs remain after goose rebuilt the state indexes", kept, len(jobs))
	}
	t.Logf("goose refused to record %s while queue.Migrate built River state indexes, then built them alone", step.suffix)
}

// pausedRiverMigrations copies the migrations into a directory of their own,
// with a statement after the last build block of river_job_state_indexes that
// waits for the advisory lock riverGoosePause. Only the order changes: every
// block runs as written.
func pausedRiverMigrations(t *testing.T, root string) string {
	t.Helper()
	dir := t.TempDir()
	sources, err := filepath.Glob(filepath.Join(root, "db/migrations", "[0-9]*.sql"))
	require(t, err)
	river := migrationFile(t, root, riverIndexSuffix)
	for _, source := range sources {
		data := read(t, source)
		if source == river {
			const end = "-- +goose StatementEnd\n"
			build := strings.LastIndex(data, "CREATE INDEX codename_river_job_")
			after := strings.Index(data[max(build, 0):], end)
			if build < 0 || after < 0 {
				t.Fatalf("%s has no index build block", river)
			}
			at := build + after + len(end)
			data = data[:at] + "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('" + riverGoosePause +
				"', 0));\n" + data[at:]
		}
		require(t, os.WriteFile(filepath.Join(dir, filepath.Base(source)), []byte(data), 0o600))
	}
	return dir
}

// holdRiverBuilds makes every state index build wait at its start for the
// advisory lock riverBuildPause, which conn takes here. The event trigger fires
// before the DDL runs, so queue.Migrate has installed River and holds the
// migrate lock while it waits.
func holdRiverBuilds(t *testing.T, h *indexHarness, conn *pgx.Conn) {
	t.Helper()
	execute(t, h.ctx, conn, "SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtextextended('"+riverBuildPause+"', 0))")
	execute(t, h.ctx, h.admin, `CREATE FUNCTION public.codename_test_hold_river_build() RETURNS event_trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			IF pg_catalog.strpos(pg_catalog.current_query(), 'codename_river_job_') > 0 THEN
				PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('`+riverBuildPause+`', 0));
			END IF;
		END
		$$;
		CREATE EVENT TRIGGER codename_test_hold_river_build ON ddl_command_start WHEN TAG IN ('CREATE INDEX')
			EXECUTE FUNCTION public.codename_test_hold_river_build()`)
}

// awaitAdvisoryWait returns once a migrator statement whose text contains
// marker waits for an advisory lock. done reports a run that ended first.
func awaitAdvisoryWait(t *testing.T, h *indexHarness, done <-chan error, marker string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting bool
		require(t, h.admin.QueryRow(h.ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
			WHERE usename = 'migrator_login' AND wait_event_type = 'Lock' AND wait_event = 'advisory'
				AND pg_catalog.strpos(query, $1) > 0)`, marker).Scan(&waiting))
		if waiting {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("the run ended before a statement with %q waited at its pause: %v", marker, err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no migrator statement with %q waited at its pause", marker)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// holdRiverReader opens a repeatable read transaction that has read river_job
// and returns it with its backend, so a concurrent index build waits for its
// snapshot. The connection closes at cleanup, which ends a reader left open by
// a failure.
func holdRiverReader(t *testing.T, h *indexHarness) (pgx.Tx, int32) {
	t.Helper()
	tx, err := connect(t, h.ctx, h.adminDSN).BeginTx(h.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	require(t, err)
	var pid int32
	var rows int64
	require(t, tx.QueryRow(h.ctx, "SELECT pg_catalog.pg_backend_pid(), count(*) FROM codename_queue.river_job").Scan(&pid, &rows))
	return tx, pid
}

func riverMigratorPool(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(dsn)
	require(t, err)
	config.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	config.ConnConfig.RuntimeParams["search_path"] = "codename,pg_catalog"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func riverTable(t *testing.T, h *indexHarness) bool {
	t.Helper()
	var exists bool
	require(t, h.admin.QueryRow(h.ctx, "SELECT pg_catalog.to_regclass('codename_queue.river_job') IS NOT NULL").Scan(&exists))
	return exists
}

// riverIndexes returns the state indexes that exist, by name.
func riverIndexes(t *testing.T, h *indexHarness) map[string]riverIndex {
	t.Helper()
	rows, err := h.admin.Query(h.ctx, `SELECT c.relname, c.oid, i.indisvalid AND i.indisready, pg_catalog.pg_get_indexdef(c.oid)
		FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
		WHERE c.relnamespace = 'codename_queue'::regnamespace AND c.relname LIKE 'codename\_river\_job\_%'`)
	require(t, err)
	indexes := make(map[string]riverIndex)
	var name string
	var index riverIndex
	_, err = pgx.ForEachRow(rows, []any{&name, &index.oid, &index.valid, &index.definition}, func() error {
		indexes[name] = index
		return nil
	})
	require(t, err)
	return indexes
}
