//go:build integration

package queue_test

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var riverStateIndexes = map[string]string{
	"codename_river_job_available": "CREATE INDEX codename_river_job_available ON codename_queue.river_job USING btree (queue, priority, scheduled_at, id) WHERE (state = 'available'::codename_queue.river_job_state)",
	"codename_river_job_scheduled": "CREATE INDEX codename_river_job_scheduled ON codename_queue.river_job USING btree (priority, scheduled_at, id) WHERE (state = ANY (ARRAY['retryable'::codename_queue.river_job_state, 'scheduled'::codename_queue.river_job_state]))",
	"codename_river_job_running":   "CREATE INDEX codename_river_job_running ON codename_queue.river_job USING btree (id) WHERE (state = 'running'::codename_queue.river_job_state)",
}

// A River write that waits this long for a table or index lock was blocked by the index build.
const riverWaitLimit = 100 * time.Millisecond

// TestRiverStateIndexes checks both paths that ensure the River state indexes.
// queue.Migrate builds them concurrently while River writers keep committing.
// The goose migration river_job_state_indexes builds them on an installation
// upgraded with goose alone and leaves valid ones without a table lock, so an
// open River write does not hold it up. Either path replaces an invalid index
// left by an interrupted concurrent build and keeps the valid ones; the goose
// migration's final validity check refuses such an index until it is replaced.
func TestRiverStateIndexes(t *testing.T) {
	f := setup(t, "river")
	migrator := rawPool(t, f.ctx, f.dsns["migrator"], "migrator")
	up, down := gooseSections(t, "_river_job_state_indexes.sql")
	requireRiverIndexes(t, f)
	exec(t, f.ctx, f.admin, `INSERT INTO codename_queue.river_job (kind, max_attempts, state, finalized_at, args)
		SELECT 'fixture.history', 1, 'completed', now(), jsonb_build_object('n', g) FROM generate_series(1, 50000) g;
		INSERT INTO codename_queue.river_job (kind, max_attempts, args)
		SELECT 'fixture.backlog', 1, jsonb_build_object('n', g) FROM generate_series(1, 5000) g;
		ANALYZE codename_queue.river_job`)

	// A table lock request queued behind an open River write would stop every
	// later River write until the lock timeout.
	open, err := riverConn(t, f).Begin(f.ctx)
	must(t, err)
	_, err = open.Exec(f.ctx, "INSERT INTO codename_queue.river_job (kind, max_attempts, args) VALUES ('fixture.open', 1, '{}')")
	must(t, err)
	kept := riverIndexOIDs(t, f)
	load := startRiverWrites(t, f)
	started := time.Now()
	applyStatements(t, f.ctx, migrator, up)
	checked := time.Since(started)
	valid := load.stop()
	must(t, open.Rollback(f.ctx))
	if valid.failures != 0 || valid.waited >= riverWaitLimit {
		t.Fatalf("the goose migration over valid indexes blocked River writers: %+v", valid)
	}
	requireRebuilt(t, kept, riverIndexOIDs(t, f), "")
	t.Logf("goose migration over valid indexes took %s beside an open River write: %d writes, longest lock wait %s",
		checked.Round(time.Millisecond), valid.writes, valid.waited)

	for name := range riverStateIndexes {
		exec(t, f.ctx, f.admin, "DROP INDEX codename_queue."+name)
	}
	reader, blocker := holdRiverReader(t, f)
	load = startRiverWrites(t, f)
	migrated := make(chan error, 1)
	go func() { migrated <- queue.Migrate(f.ctx, migrator) }()
	awaitRiverBlocked(t, f, blocker)
	before := load.writes.Load()
	load.awaitWrites(t, before+20)
	must(t, reader.Commit(f.ctx))
	must(t, <-migrated)
	concurrent := load.stop()
	if concurrent.failures != 0 || concurrent.waited >= riverWaitLimit {
		t.Fatalf("queue.Migrate blocked River writers: %+v", concurrent)
	}
	requireRiverIndexes(t, f)
	t.Logf("queue.Migrate built the state indexes concurrently: %d writes while it waited for a reader, longest lock wait %s",
		load.writes.Load()-before, concurrent.waited)

	interruptRiverBuild(t, f, migrator, "codename_river_job_running")
	if refused := pgError(f, migrator, up[len(up)-1]); refused == nil || refused.Code != "55000" {
		t.Fatalf("the goose validity check passed over the invalid index left by queue.Migrate: %v", refused)
	}
	kept = riverIndexOIDs(t, f)
	load = startRiverWrites(t, f)
	applyStatements(t, f.ctx, migrator, up)
	fallback := load.stop()
	requireRiverIndexes(t, f)
	requireRebuilt(t, kept, riverIndexOIDs(t, f), "codename_river_job_running")
	t.Logf("goose migration replaced the invalid index left by queue.Migrate: longest River lock wait %s", fallback.waited)

	interruptRiverBuild(t, f, migrator, "codename_river_job_scheduled")
	kept = riverIndexOIDs(t, f)
	must(t, queue.Migrate(f.ctx, migrator))
	requireRiverIndexes(t, f)
	requireRebuilt(t, kept, riverIndexOIDs(t, f), "codename_river_job_scheduled")

	kept = riverIndexOIDs(t, f)
	applyStatements(t, f.ctx, migrator, up)
	requireRebuilt(t, kept, riverIndexOIDs(t, f), "")
	applyStatements(t, f.ctx, migrator, down)
	if left := riverIndexOIDs(t, f); len(left) != 0 {
		t.Fatalf("goose Down left River state indexes: %v", left)
	}
	load = startRiverWrites(t, f)
	applyStatements(t, f.ctx, migrator, up)
	rebuilt := load.stop()
	if rebuilt.failures != 0 {
		t.Fatalf("River writes failed during the goose migration: %+v", rebuilt)
	}
	requireRiverIndexes(t, f)
	t.Logf("goose migration built the three indexes over 55,000 jobs in short transactions: longest River lock wait %s",
		rebuilt.waited)
}

// TestRiverMigrateOverlap starts a second queue.Migrate, as a second installer
// would, while a reader holds the first run's concurrent build. The second run
// must wait for the first instead of dropping the index it is building, and the
// goose migration must refuse at once instead of dropping that index or queueing
// behind the build; its final validity check refuses the index under
// construction as well. Both runs succeed and each state index ends valid once.
func TestRiverMigrateOverlap(t *testing.T) {
	f := setup(t, "river")
	const second = "cn-river-migrate-second"
	runs := []*pgxpool.Pool{
		rawPool(t, f.ctx, f.dsns["migrator"], "migrator"),
		rawPool(t, f.ctx, applicationDSN(t, f.dsns["migrator"], second), "migrator"),
	}
	up, _ := gooseSections(t, "_river_job_state_indexes.sql")
	for name := range riverStateIndexes {
		exec(t, f.ctx, f.admin, "DROP INDEX codename_queue."+name)
	}
	reader, blocker := holdRiverReader(t, f)
	migrated := make(chan error, len(runs))
	go func() { migrated <- queue.Migrate(f.ctx, runs[0]) }()
	awaitRiverBlocked(t, f, blocker)
	building := riverIndexOIDs(t, f)
	go func() { migrated <- queue.Migrate(f.ctx, runs[1]) }()
	pollRiver(t, f, "the second queue.Migrate never waited for the first", `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
		WHERE application_name = $1 AND (pg_catalog.cardinality(pg_catalog.pg_blocking_pids(pid)) > 0
			OR pg_catalog.strpos(query, 'pg_try_advisory_lock') > 0))`, second)

	if refused := pgError(f, runs[0], up[0]); refused == nil || refused.Code != "55P03" ||
		!strings.Contains(refused.Message, "queue.Migrate") {
		t.Errorf("the goose migration did not refuse while queue.Migrate was building: %v", refused)
	}
	if refused := pgError(f, runs[0], up[len(up)-1]); refused == nil || refused.Code != "55000" ||
		!strings.Contains(refused.Message, "codename_river_job_available") {
		t.Errorf("the goose validity check passed while queue.Migrate was building: %v", refused)
	}
	if during := riverIndexOIDs(t, f); !maps.Equal(during, building) {
		t.Errorf("the index under construction changed while the first run waited: %v → %v", building, during)
	}
	must(t, reader.Commit(f.ctx))
	for range runs {
		if err := <-migrated; err != nil {
			t.Errorf("overlapping queue.Migrate: %v", err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	requireRiverIndexes(t, f)
	final := riverIndexOIDs(t, f)
	for name, oid := range building {
		if final[name] != oid {
			t.Fatalf("index %s was rebuilt by the second run: %d → %d", name, oid, final[name])
		}
	}
	t.Logf("the second queue.Migrate waited for the first; %d index under construction kept", len(building))
}

// pgError runs statement and returns the PostgreSQL error it fails with, or nil.
func pgError(f *fixture, pool *pgxpool.Pool, statement string) *pgconn.PgError {
	var failed *pgconn.PgError
	if _, err := pool.Exec(f.ctx, statement); !errors.As(err, &failed) {
		return nil
	}
	return failed
}

// applicationDSN sets application_name, so the sessions of one pool can be told apart.
func applicationDSN(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	must(t, err)
	query := u.Query()
	query.Set("application_name", name)
	u.RawQuery = query.Encode()
	return u.String()
}

// gooseSections returns the Up and Down statements of the migration whose file
// name ends in suffix, split the way goose runs them.
func gooseSections(t *testing.T, suffix string) ([]string, []string) {
	t.Helper()
	matches, err := filepath.Glob("../../../db/migrations/[0-9]*" + suffix)
	must(t, err)
	if len(matches) != 1 {
		t.Fatalf("%d migrations end in %s", len(matches), suffix)
	}
	source := file(t, matches[0])
	up, down, found := strings.Cut(source, "-- +goose Down")
	if !found || !strings.Contains(up, "-- +goose NO TRANSACTION") {
		t.Fatalf("%s must be a NO TRANSACTION migration with a Down section", matches[0])
	}
	return testkit.PostgresMigrationStatements(up), testkit.PostgresMigrationStatements("-- +goose NO TRANSACTION\n" + down)
}

func applyStatements(t *testing.T, ctx context.Context, pool *pgxpool.Pool, statements []string) {
	t.Helper()
	for _, statement := range statements {
		exec(t, ctx, pool, statement)
	}
}

func requireRiverIndexes(t *testing.T, f *fixture) {
	t.Helper()
	rows, err := f.admin.Query(f.ctx, `SELECT c.relname, pg_catalog.pg_get_indexdef(i.indexrelid), i.indisvalid AND i.indisready
		FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
		WHERE i.indrelid = 'codename_queue.river_job'::regclass AND c.relname LIKE 'codename\_river\_job\_%'`)
	must(t, err)
	actual, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		var name, definition string
		var valid bool
		err := row.Scan(&name, &definition, &valid)
		if err == nil && (!valid || riverStateIndexes[name] != definition) {
			t.Errorf("index %s: valid %t, definition %q", name, valid, definition)
		}
		return name, err
	})
	must(t, err)
	if len(actual) != len(riverStateIndexes) || t.Failed() {
		t.Fatalf("River state indexes = %v, want the %d valid definitions", actual, len(riverStateIndexes))
	}
}

func riverIndexOIDs(t *testing.T, f *fixture) map[string]uint32 {
	t.Helper()
	rows, err := f.admin.Query(f.ctx, `SELECT c.relname, c.oid FROM pg_catalog.pg_index i
		JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
		WHERE i.indrelid = 'codename_queue.river_job'::regclass AND c.relname LIKE 'codename\_river\_job\_%'`)
	must(t, err)
	oids := make(map[string]uint32)
	var name string
	var oid uint32
	_, err = pgx.ForEachRow(rows, []any{&name, &oid}, func() error {
		oids[name] = oid
		return nil
	})
	must(t, err)
	return oids
}

// requireRebuilt checks that only the named index was replaced.
func requireRebuilt(t *testing.T, before, after map[string]uint32, rebuilt string) {
	t.Helper()
	for name := range riverStateIndexes {
		if (before[name] != after[name]) != (name == rebuilt) {
			t.Fatalf("index %s: %d → %d; only %q should be rebuilt", name, before[name], after[name], rebuilt)
		}
	}
}

// interruptRiverBuild drops one state index and cancels queue.Migrate while a
// reader holds the concurrent rebuild, as a deploy timeout would. The build
// must leave an invalid index behind.
func interruptRiverBuild(t *testing.T, f *fixture, migrator *pgxpool.Pool, name string) {
	t.Helper()
	exec(t, f.ctx, f.admin, "DROP INDEX codename_queue."+name)
	reader, blocker := holdRiverReader(t, f)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	migrated := make(chan error, 1)
	go func() { migrated <- queue.Migrate(ctx, migrator) }()
	awaitRiverBlocked(t, f, blocker)
	cancel()
	if err := <-migrated; err == nil {
		t.Fatal("queue.Migrate completed while a reader held its concurrent build")
	}
	awaitRiverIdle(t, f)
	var valid bool
	must(t, f.admin.QueryRow(f.ctx, "SELECT indisvalid FROM pg_catalog.pg_index WHERE indexrelid = pg_catalog.to_regclass($1)",
		"codename_queue."+name).Scan(&valid))
	if valid {
		t.Fatalf("the interrupted build of %s left a valid index", name)
	}
	must(t, reader.Commit(f.ctx))
}

// holdRiverReader opens a repeatable read transaction that has read river_job
// and returns it with its backend, so a concurrent index build waits for its
// snapshot. The connection closes at cleanup, which ends a reader left open by
// a failure.
func holdRiverReader(t *testing.T, f *fixture) (pgx.Tx, int32) {
	t.Helper()
	tx, err := riverConn(t, f).BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	must(t, err)
	var pid int32
	var rows int64
	must(t, tx.QueryRow(f.ctx, "SELECT pg_catalog.pg_backend_pid(), count(*) FROM codename_queue.river_job").Scan(&pid, &rows))
	return tx, pid
}

// awaitRiverBlocked waits until the reader's backend blocks a migrator
// statement. A concurrent build also waits briefly for each writer, so only a
// wait on the reader counts.
func awaitRiverBlocked(t *testing.T, f *fixture, reader int32) {
	t.Helper()
	pollRiver(t, f, "the reader never blocked the River migrator", `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
		WHERE usename = 'migrator_queue_login' AND state = 'active' AND $1 = ANY(pg_catalog.pg_blocking_pids(pid)))`, reader)
}

// awaitRiverIdle waits until no migrator statement runs.
func awaitRiverIdle(t *testing.T, f *fixture) {
	t.Helper()
	pollRiver(t, f, "a River migrator statement kept running", `SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
		WHERE usename = 'migrator_queue_login' AND state = 'active')`)
}

func pollRiver(t *testing.T, f *fixture, failure, query string, args ...any) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var reached bool
		must(t, f.admin.QueryRow(f.ctx, query, args...).Scan(&reached))
		if reached {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(failure)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func riverConn(t *testing.T, f *fixture) *pgx.Conn {
	t.Helper()
	conn, err := pgx.ConnectConfig(f.ctx, f.admin.Config().ConnConfig.Copy())
	must(t, err)
	t.Cleanup(func() {
		closing, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 5*time.Second)
		defer cancel()
		_ = conn.Close(closing)
	})
	return conn
}

type riverLoad struct {
	cancel   context.CancelFunc
	group    sync.WaitGroup
	once     sync.Once
	writes   atomic.Int64
	failures atomic.Int64
	waited   atomic.Int64 // longest relation lock wait of a writer seen by the sampler, nanoseconds
	firstErr atomic.Value
}

type riverResult struct {
	writes, failures int64
	waited           time.Duration
	err              any
}

// startRiverWrites inserts River jobs one per transaction on two connections
// and samples how long either waits for a table or index lock.
func startRiverWrites(t *testing.T, f *fixture) *riverLoad {
	t.Helper()
	writers := []*pgx.Conn{riverConn(t, f), riverConn(t, f)}
	sampler := riverConn(t, f)
	ctx, cancel := context.WithCancel(f.ctx)
	load := &riverLoad{cancel: cancel}
	// Cleanups run last first, so the load stops before its connections close.
	t.Cleanup(func() { load.stop() })
	pids := make([]int32, len(writers))
	for i, conn := range writers {
		must(t, conn.QueryRow(f.ctx, "SELECT pg_backend_pid()").Scan(&pids[i]))
		load.group.Go(func() { load.write(ctx, conn) })
	}
	load.group.Go(func() { load.sample(ctx, sampler, pids) })
	load.awaitWrites(t, 1)
	return load
}

// write inserts one job per transaction until the load stops.
func (load *riverLoad) write(ctx context.Context, conn *pgx.Conn) {
	for n := int64(1); ; n++ {
		_, err := conn.Exec(ctx, `INSERT INTO codename_queue.river_job (kind, max_attempts, args)
			VALUES ('fixture.write', 1, jsonb_build_object('n', $1::bigint))`, n)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			load.fail(err)
		default:
			load.writes.Add(1)
		}
	}
}

// sample records the longest time either writer has waited for a table or index lock.
func (load *riverLoad) sample(ctx context.Context, sampler *pgx.Conn, pids []int32) {
	for ctx.Err() == nil {
		var waited float64
		err := sampler.QueryRow(ctx, `SELECT coalesce(max(extract(epoch FROM pg_catalog.clock_timestamp() - waitstart)), 0)::float8
			FROM pg_catalog.pg_locks WHERE NOT granted AND locktype = 'relation' AND pid = ANY($1)`, pids).Scan(&waited)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			load.fail(err)
			return
		}
		for current, value := load.waited.Load(), int64(waited*float64(time.Second)); value > current; current = load.waited.Load() {
			if load.waited.CompareAndSwap(current, value) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (load *riverLoad) fail(err error) {
	load.failures.Add(1)
	load.firstErr.CompareAndSwap(nil, err.Error())
}

func (load *riverLoad) awaitWrites(t *testing.T, count int64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for load.writes.Load() < count {
		if time.Now().After(deadline) || load.failures.Load() != 0 {
			t.Fatalf("River writers stalled at %d of %d writes (%v)", load.writes.Load(), count, load.firstErr.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (load *riverLoad) stop() riverResult {
	load.once.Do(func() {
		load.cancel()
		load.group.Wait()
	})
	return riverResult{writes: load.writes.Load(), failures: load.failures.Load(),
		waited: time.Duration(load.waited.Load()), err: load.firstErr.Load()}
}
