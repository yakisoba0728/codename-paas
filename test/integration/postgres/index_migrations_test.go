//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	indexInstallation = "00000000-0000-4000-8000-000000000001"
	indexOrg          = "00000000-0000-4000-8000-00000000000a"
	indexProject      = "00000000-0000-4000-8000-0000000000a2"
	indexEnvironment  = "00000000-0000-4000-8000-0000000000a3"
	indexApplication  = "00000000-0000-4000-8000-0000000000a8"
	indexOperation    = "00000000-0000-4000-8000-0000000000f1"
	indexActor        = "00000000-0000-4000-8000-0000000000a1"
	// A write that waits this long for a table or index lock means the DDL blocked writers.
	writerWaitLimit = 100 * time.Millisecond
	// Every refusal of an online index migration tells the operator that a rerun is safe.
	retryAdvice = "the version was not recorded, run goose again"
)

// indexStep names an online index migration by its file name suffix, so the
// checks follow the migration when its version number changes.
type indexStep struct {
	suffix  string
	table   string            // table the writers load while Up runs
	creates map[string]string // index name to pg_get_indexdef after Up
	drops   map[string]string // index name to pg_get_indexdef before Up and after Down
	stats   string            // extended statistics that Up creates
	version int64
}

func indexSteps() []indexStep {
	return []indexStep{
		{suffix: "_audit_operation_index.sql", table: "audit_events", creates: map[string]string{"audit_events_operation": "CREATE INDEX audit_events_operation ON codename.audit_events USING btree (org_id, operation_id, id) WHERE (operation_id IS NOT NULL)"}},
		{suffix: "_domain_event_source_index.sql", table: "domain_events", creates: map[string]string{"domain_events_source": "CREATE INDEX domain_events_source ON codename.domain_events USING btree (org_id, source, occurred_at DESC, id DESC)"}},
		{suffix: "_webhook_pending_index.sql", table: "webhook_deliveries", creates: map[string]string{"webhook_pending": "CREATE INDEX webhook_pending ON codename.webhook_deliveries USING btree (org_id, received_at, id) WHERE (processed_at IS NULL)"}},
		{suffix: "_revision_history_index.sql", table: "revisions", creates: map[string]string{"revisions_history": "CREATE INDEX revisions_history ON codename.revisions USING btree (org_id, project_id, environment_id, application_id, created_at DESC, id DESC)"}},
		{suffix: "_release_history_keyset_index.sql", table: "releases", creates: map[string]string{"releases_history_keyset": "CREATE INDEX releases_history_keyset ON codename.releases USING btree (org_id, application_id, created_at DESC, id DESC)"}},
		{suffix: "_release_history_retire.sql", table: "releases", drops: map[string]string{"releases_history": "CREATE INDEX releases_history ON codename.releases USING btree (org_id, application_id, created_at DESC, id)"}},
		{suffix: "_domain_event_scope_statistics.sql", table: "domain_events", stats: "domain_events_scope"},
	}
}

// Writers insert rows of the seed's organization A. Replica mode skips foreign
// keys, so the rows need no parents; checks and unique keys still apply.
var indexWrites = map[string]string{
	"audit_events": `INSERT INTO codename.audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
		VALUES ('` + indexOrg + `',gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'fixture.write','allowed',
			jsonb_build_object('n',$1::bigint))`,
	"domain_events": `INSERT INTO codename.domain_events (org_id,id,project_id,environment_id,event_type,source,occurred_at,payload)
		VALUES ('` + indexOrg + `',gen_random_uuid(),'` + indexProject + `','` + indexEnvironment + `',
			'example.codename.fixture','fixture/write/'||$1::bigint,clock_timestamp(),'{}')`,
	"webhook_deliveries": `INSERT INTO codename.webhook_deliveries (org_id,source_id,delivery_id,event_type,raw_body,signature_header)
		VALUES ('` + indexOrg + `',gen_random_uuid(),gen_random_uuid(),'push',int8send($1::bigint),'sha256='||repeat('a',64))`,
	"revisions": `INSERT INTO codename.revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,
			origin_operation_id,origin_plan_id)
		VALUES ('` + indexOrg + `','` + indexProject + `','` + indexEnvironment + `','` + indexApplication + `',gen_random_uuid(),
			sha256(int8send($1::bigint)),'{}',gen_random_uuid(),gen_random_uuid())`,
	"releases": `INSERT INTO codename.releases (org_id,project_id,environment_id,application_id,id,revision_id,generation,
			observed_generation,phase)
		VALUES ('` + indexOrg + `','` + indexProject + `','` + indexEnvironment + `','` + indexApplication + `',gen_random_uuid(),
			gen_random_uuid(),$1::bigint,0,'Pending')`,
}

type indexHarness struct {
	ctx      context.Context
	admin    *pgx.Conn
	adminDSN string
	root     string
	goose    func(timeout string, args ...string) error
}

// checkOnlineIndexMigrations starts from an empty schema just before the
// online index migrations. Each step runs Up while writers load its table and
// an open snapshot or reader holds the concurrent DDL, then Down and Up again
// with catalog checks; an index step must also refuse to record its version
// over an invalid index or replace it while ANALYZE holds the table, and its
// second Up is overlapped by another goose run. Each refusal must give goose
// its cause and the retry advice. Interrupted builds and drops are retried,
// and the plans of the queries that the indexes serve are checked on a seeded
// distribution. The schema is left fully migrated and empty.
func checkOnlineIndexMigrations(t *testing.T, ctx context.Context, admin *pgx.Conn, adminDSN, root string, dsns map[string]string) {
	t.Helper()
	envfile := migrationEnv(t, dsns["migrator"], "codename_migrator")
	h := &indexHarness{ctx: ctx, admin: admin, adminDSN: adminDSN, root: root, goose: func(timeout string, args ...string) error {
		return runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), append([]string{"-env", envfile,
			"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version",
			"-timeout", timeout}, args...)...)
	}}
	steps := indexSteps()
	for i := range steps {
		steps[i].version = migrationVersion(t, root, steps[i].suffix)
		if i > 0 && steps[i].version <= steps[i-1].version {
			t.Fatalf("online index migrations are out of order at %s", steps[i].suffix)
		}
	}
	require(t, h.goose("30s", "down-to", strconv.FormatInt(steps[0].version-1, 10)))
	for _, step := range steps {
		h.requireCatalog(t, step, false)
	}
	h.checkBlockingControls(t, ctx)
	for _, step := range steps {
		if len(step.creates) != 0 {
			h.checkSkippedInvalid(t, step)
		}
		switch step.suffix {
		case "_release_history_keyset_index.sql":
			h.interrupt(t, ctx, step)
		case "_release_history_retire.sql":
			h.checkRetireGuard(t, step)
			h.interrupt(t, ctx, step)
		}
		h.applyUnderWrites(t, ctx, step)
		h.requireCatalog(t, step, true)
		require(t, h.goose("30s", "down"))
		h.requireCatalog(t, step, false)
		if len(step.creates) != 0 {
			h.checkOverlappingRuns(t, step)
		} else {
			require(t, h.goose("30s", "up-to", strconv.FormatInt(step.version, 10)))
		}
		h.requireCatalog(t, step, true)
	}
	require(t, h.goose("30s", "up"))
	execute(t, ctx, admin, "TRUNCATE codename.installations CASCADE")
	h.checkPlans(t, root, dsns)
	execute(t, ctx, admin, "TRUNCATE codename.installations CASCADE")
}

func migrationVersion(t *testing.T, root, suffix string) int64 {
	t.Helper()
	digits, _, _ := strings.Cut(filepath.Base(migrationFile(t, root, suffix)), "_")
	version, err := strconv.ParseInt(digits, 10, 64)
	require(t, err)
	return version
}

func migrationFile(t *testing.T, root, suffix string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(root, "db/migrations", "[0-9]*"+suffix))
	require(t, err)
	if len(matches) != 1 {
		t.Fatalf("%d migrations end in %s", len(matches), suffix)
	}
	return matches[0]
}

func (h *indexHarness) requireCatalog(t *testing.T, step indexStep, applied bool) {
	t.Helper()
	for name, definition := range step.creates {
		h.requireIndex(t, name, definition, applied)
	}
	for name, definition := range step.drops {
		h.requireIndex(t, name, definition, !applied)
	}
	if step.stats == "" {
		return
	}
	var kinds string
	err := h.admin.QueryRow(h.ctx, `SELECT stxkind::text FROM pg_catalog.pg_statistic_ext
		WHERE stxnamespace = 'codename'::regnamespace AND stxname = $1`, step.stats).Scan(&kinds)
	switch {
	case applied && (err != nil || kinds != "{f}"):
		t.Fatalf("statistics %s = %q (%v), want dependencies", step.stats, kinds, err)
	case !applied && !errors.Is(err, pgx.ErrNoRows):
		t.Fatalf("statistics %s exists without its migration (%v)", step.stats, err)
	}
}

func (h *indexHarness) requireIndex(t *testing.T, name, definition string, present bool) {
	t.Helper()
	var actual string
	var valid bool
	err := h.admin.QueryRow(h.ctx, `SELECT pg_catalog.pg_get_indexdef(indexrelid), indisvalid AND indisready
		FROM pg_catalog.pg_index WHERE indexrelid = pg_catalog.to_regclass('codename.' || $1)`, name).Scan(&actual, &valid)
	switch {
	case present && (err != nil || actual != definition || !valid):
		t.Fatalf("index %s = %q, valid %t (%v); want %q", name, actual, valid, err, definition)
	case !present && !errors.Is(err, pgx.ErrNoRows):
		t.Fatalf("index %s = %q, valid %t (%v); want none", name, actual, valid, err)
	}
	var leftovers int
	require(t, h.admin.QueryRow(h.ctx, `SELECT count(*) FROM pg_catalog.pg_indexes
		WHERE schemaname = 'codename' AND indexname = $1 || '_invalid'`, name).Scan(&leftovers))
	if leftovers != 0 {
		t.Fatalf("index %s_invalid was left behind", name)
	}
}

// applyUnderWrites runs Up while writers insert into the step's table. For an
// index step an open reader makes the concurrent DDL wait, and the writers
// must keep committing during that wait without waiting for a lock.
func (h *indexHarness) applyUnderWrites(t *testing.T, ctx context.Context, step indexStep) {
	t.Helper()
	online := step.stats == ""
	var reader pgx.Tx
	var blocker int32
	if online {
		reader, blocker = h.holdReader(t, step.table)
	}
	load := h.startWrites(t, ctx, step.table, 3)
	load.awaitWrites(t, 1)
	started := time.Now()
	done := h.background(t, "30s", "up-to", strconv.FormatInt(step.version, 10))
	var during int64
	if online {
		h.awaitMigrationWait(t, done, blocker)
		before := load.writes.Load()
		load.awaitWrites(t, before+20)
		during = load.writes.Load() - before
		require(t, reader.Commit(h.ctx))
	}
	require(t, <-done)
	elapsed := time.Since(started)
	result := load.stop()
	if result.failures != 0 || result.waited >= writerWaitLimit {
		t.Fatalf("%s blocked writers: %+v", step.suffix, result)
	}
	t.Logf("%s Up %s under writes: %d writes during the DDL wait, %d in total, slowest write %s, longest lock wait %s",
		step.suffix, elapsed.Round(time.Millisecond), during, result.writes, result.slowest, result.waited)
}

// interrupt cancels Up while an open reader holds its concurrent DDL, as a
// deploy timeout would. Writers keep running, the version stays unapplied, and
// the index is left invalid for the retry.
func (h *indexHarness) interrupt(t *testing.T, ctx context.Context, step indexStep) {
	t.Helper()
	reader, blocker := h.holdReader(t, step.table)
	load := h.startWrites(t, ctx, step.table, 2)
	load.awaitWrites(t, 1)
	done := h.background(t, "30s", "up-to", strconv.FormatInt(step.version, 10))
	h.awaitMigrationWait(t, done, blocker)
	var cancelled bool
	require(t, h.admin.QueryRow(h.ctx, `SELECT coalesce(bool_and(pg_catalog.pg_cancel_backend(pid)), false)
		FROM pg_catalog.pg_stat_activity WHERE usename = 'migrator_login' AND state = 'active'
			AND $1 = ANY(pg_catalog.pg_blocking_pids(pid))`, blocker).Scan(&cancelled))
	if err := <-done; !cancelled || err == nil {
		t.Fatalf("%s was not interrupted: cancelled %t, %v", step.suffix, cancelled, err)
	}
	h.awaitMigrationIdle(t)
	result := load.stop()
	if result.failures != 0 || result.waited >= writerWaitLimit {
		t.Fatalf("interrupted %s blocked writers: %+v", step.suffix, result)
	}
	var applied bool
	require(t, h.admin.QueryRow(h.ctx, `SELECT EXISTS (SELECT FROM codename_migrations.goose_db_version
		WHERE version_id = $1 AND is_applied)`, step.version).Scan(&applied))
	names := make([]string, 0, 1)
	for name := range step.creates {
		names = append(names, name)
	}
	for name := range step.drops {
		names = append(names, name)
	}
	for _, name := range names {
		var valid bool
		err := h.admin.QueryRow(h.ctx, "SELECT indisvalid FROM pg_catalog.pg_index WHERE indexrelid = pg_catalog.to_regclass('codename.' || $1)",
			name).Scan(&valid)
		if applied || err != nil || valid {
			t.Fatalf("interrupted %s: applied %t, index %s valid %t (%v); want an unapplied step and an invalid index",
				step.suffix, applied, name, valid, err)
		}
	}
	require(t, reader.Commit(h.ctx))
	t.Logf("%s cancelled while waiting: %s left invalid, %d writes, longest lock wait %s",
		step.suffix, strings.Join(names, ","), result.writes, result.waited)
}

// checkOverlappingRuns starts a second goose run while an open reader holds the
// first run's concurrent build. goose does not lock out other runs, so the
// second reaches the same step and finds the index invalid. It must fail at
// once instead of renaming that index for cleanup or waiting behind the build,
// and the first run then completes with the index it built.
func (h *indexHarness) checkOverlappingRuns(t *testing.T, step indexStep) {
	t.Helper()
	version := strconv.FormatInt(step.version, 10)
	reader, blocker := h.holdReader(t, step.table)
	first := h.background(t, "30s", "up-to", version)
	h.awaitMigrationWait(t, first, blocker)
	building := h.indexOIDs(t, step)
	started := time.Now()
	second := h.background(t, "30s", "up-to", version)
	select {
	case err := <-second:
		if err == nil {
			t.Fatalf("%s: an overlapping goose run applied the step during the first run's build", step.suffix)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: an overlapping goose run waited behind the first run's build; index OIDs %v, were %v",
			step.suffix, h.indexOIDs(t, step), building)
	}
	refused := time.Since(started)
	h.requireRefusal(t, step, "RENAME TO", "55P03", "another goose run building it", retryAdvice)
	if during := h.indexOIDs(t, step); !maps.Equal(during, building) {
		t.Fatalf("%s: the overlapping run changed the index under construction: %v → %v", step.suffix, building, during)
	}
	require(t, reader.Commit(h.ctx))
	require(t, <-first)
	if after := h.indexOIDs(t, step); !maps.Equal(after, building) {
		t.Fatalf("%s: the index built by the first run was replaced: %v → %v", step.suffix, building, after)
	}
	if rows := h.versionRows(t, step); rows != 1 {
		t.Fatalf("%s: %d version rows after overlapping runs, want 1", step.suffix, rows)
	}
	t.Logf("%s: an overlapping goose run failed after %s without touching the build; the first run kept its index",
		step.suffix, refused.Round(time.Millisecond))
}

// checkSkippedInvalid leaves the step's index invalid after the cleanup block
// has passed, as an overlapping run whose build failed would. The index is
// valid while the cleanup checks it; Up then waits to build behind a table
// lock, and the index is marked invalid before that lock ends. CREATE INDEX
// CONCURRENTLY IF NOT EXISTS skips the existing index, so the step must fail
// at its validity check without recording its version. Up then runs again
// while ANALYZE holds the table lock that VACUUM and autovacuum also take;
// the cleanup must refuse at once and keep the invalid index.
func (h *indexHarness) checkSkippedInvalid(t *testing.T, step indexStep) {
	t.Helper()
	for _, definition := range step.creates {
		execute(t, h.ctx, h.admin, definition)
	}
	tx, err := connect(t, h.ctx, h.adminDSN).Begin(h.ctx)
	require(t, err)
	var holder int32
	require(t, tx.QueryRow(h.ctx, "SELECT pg_catalog.pg_backend_pid()").Scan(&holder))
	_, err = tx.Exec(h.ctx, "LOCK TABLE codename."+pgx.Identifier{step.table}.Sanitize()+" IN SHARE UPDATE EXCLUSIVE MODE")
	require(t, err)
	done := h.background(t, "30s", "up-to", strconv.FormatInt(step.version, 10))
	h.awaitMigrationWait(t, done, holder)
	for name := range step.creates {
		_, err = tx.Exec(h.ctx, `UPDATE pg_catalog.pg_index SET indisvalid = false
			WHERE indexrelid = pg_catalog.to_regclass('codename.' || $1)`, name)
		require(t, err)
	}
	require(t, tx.Commit(h.ctx))
	if err := <-done; err == nil {
		t.Fatalf("%s recorded its version over an invalid index", step.suffix)
	}
	if rows := h.versionRows(t, step); rows != 0 {
		t.Fatalf("%s: %d version rows after the refused Up, want none", step.suffix, rows)
	}
	for name := range step.creates {
		h.requireRefusal(t, step, "is not valid", "55000", "codename."+name+" is not valid", retryAdvice)
	}

	analyze, err := connect(t, h.ctx, h.adminDSN).Begin(h.ctx)
	require(t, err)
	_, err = analyze.Exec(h.ctx, "ANALYZE codename."+pgx.Identifier{step.table}.Sanitize())
	require(t, err)
	invalid := h.indexOIDs(t, step)
	err = h.goose("30s", "up-to", strconv.FormatInt(step.version, 10))
	h.requireRefusal(t, step, "RENAME TO", "55P03", "VACUUM, ANALYZE or autovacuum holds codename."+step.table, retryAdvice)
	require(t, analyze.Commit(h.ctx))
	if after := h.indexOIDs(t, step); err == nil || !maps.Equal(after, invalid) || h.versionRows(t, step) != 0 {
		t.Fatalf("%s: Up applied (%v), changed the invalid index %v → %v or recorded its version while ANALYZE held the table",
			step.suffix, err, invalid, after)
	}
	for name := range step.creates {
		execute(t, h.ctx, h.admin, "DROP INDEX codename."+pgx.Identifier{name}.Sanitize())
	}
	h.requireCatalog(t, step, false)
	t.Logf("%s refused to record its version over an index left invalid after its cleanup, and to replace it under ANALYZE",
		step.suffix)
}

// requireRefusal runs the step's Up block that contains marker and checks the
// error text that goose prints for it: the driver's "ERROR: <message>
// (SQLSTATE <code>)", without HINT or DETAIL. The goose runner keeps no output
// of a failed run, so the block runs here as goose would run it.
func (h *indexHarness) requireRefusal(t *testing.T, step indexStep, marker, code string, phrases ...string) {
	t.Helper()
	var refused *pgconn.PgError
	if _, err := h.admin.Exec(h.ctx, upBlock(t, h.root, step.suffix, marker)); !errors.As(err, &refused) || refused.Code != code {
		t.Fatalf("%s: the block with %q did not refuse with %s: %v", step.suffix, marker, code, err)
	}
	for _, phrase := range phrases {
		if !strings.Contains(refused.Error(), phrase) {
			t.Fatalf("%s: goose would print %q without %q", step.suffix, refused.Error(), phrase)
		}
	}
}

// upBlock returns the StatementBegin block of the step's Up section that contains marker.
func upBlock(t *testing.T, root, suffix, marker string) string {
	t.Helper()
	source, err := os.ReadFile(migrationFile(t, root, suffix))
	require(t, err)
	rest, _, _ := strings.Cut(string(source), "-- +goose Down")
	for {
		_, after, begun := strings.Cut(rest, "-- +goose StatementBegin\n")
		block, next, ended := strings.Cut(after, "-- +goose StatementEnd")
		switch {
		case !begun || !ended:
			t.Fatalf("%s has no Up block with %q", suffix, marker)
		case strings.Contains(block, marker):
			return block
		}
		rest = next
	}
}

func (h *indexHarness) versionRows(t *testing.T, step indexStep) int {
	t.Helper()
	var rows int
	require(t, h.admin.QueryRow(h.ctx, "SELECT count(*) FROM codename_migrations.goose_db_version WHERE version_id = $1",
		step.version).Scan(&rows))
	return rows
}

// indexOIDs returns the OID of each index the step creates, or 0 when the name is absent.
func (h *indexHarness) indexOIDs(t *testing.T, step indexStep) map[string]uint32 {
	t.Helper()
	oids := make(map[string]uint32, len(step.creates))
	for name := range step.creates {
		var oid uint32
		require(t, h.admin.QueryRow(h.ctx, "SELECT coalesce(pg_catalog.to_regclass('codename.' || $1)::oid, 0)",
			name).Scan(&oid))
		oids[name] = oid
	}
	return oids
}

// checkRetireGuard runs the retire step while its replacement is invalid. The
// step must refuse and keep the index it would drop.
func (h *indexHarness) checkRetireGuard(t *testing.T, step indexStep) {
	t.Helper()
	const replacement = "UPDATE pg_catalog.pg_index SET indisvalid = %t WHERE indexrelid = 'codename.releases_history_keyset'::regclass"
	execute(t, h.ctx, h.admin, fmt.Sprintf(replacement, false))
	err := h.goose("30s", "up-to", strconv.FormatInt(step.version, 10))
	execute(t, h.ctx, h.admin, fmt.Sprintf(replacement, true))
	if err == nil {
		t.Fatal("the old release history index was retired while its replacement was invalid")
	}
	h.requireCatalog(t, step, false)
}

// checkBlockingControls shows that the write probe detects blocking DDL: an
// index built inside an open transaction holds SHARE until it ends, and a plain
// DROP INDEX queued behind an open reader makes later writers queue behind it.
func (h *indexHarness) checkBlockingControls(t *testing.T, ctx context.Context) {
	t.Helper()
	builder := connect(t, h.ctx, h.adminDSN)
	load := h.startWrites(t, ctx, "releases", 2)
	load.awaitWrites(t, 1)
	tx, err := builder.Begin(h.ctx)
	require(t, err)
	_, err = tx.Exec(h.ctx, "CREATE INDEX cn_blocking_build ON codename.releases (created_at)")
	require(t, err)
	before := load.writes.Load()
	time.Sleep(700 * time.Millisecond)
	blocked := load.writes.Load() - before
	require(t, tx.Rollback(h.ctx))
	build := load.stop()
	if blocked > 2 || build.waited < 300*time.Millisecond {
		t.Fatalf("the probe missed writers blocked by a transactional index build: %d writes, %+v", blocked, build)
	}

	execute(t, h.ctx, h.admin, "CREATE INDEX cn_blocking_drop ON codename.releases (created_at)")
	reader, _ := h.holdReader(t, "releases")
	load = h.startWrites(t, ctx, "releases", 2)
	load.awaitWrites(t, 1)
	dropper := connect(t, h.ctx, h.adminDSN)
	execute(t, h.ctx, dropper, "SET lock_timeout = '1500ms'")
	var pid int32
	require(t, dropper.QueryRow(h.ctx, "SELECT pg_backend_pid()").Scan(&pid))
	dropped, finished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(finished)
		_, err := dropper.Exec(h.ctx, "DROP INDEX codename.cn_blocking_drop")
		dropped <- err
	}()
	t.Cleanup(func() { <-finished })
	h.awaitBackendWait(t, pid)
	before = load.writes.Load()
	time.Sleep(300 * time.Millisecond)
	blocked = load.writes.Load() - before
	err = <-dropped
	drop := load.stop()
	require(t, reader.Commit(h.ctx))
	execute(t, h.ctx, h.admin, "DROP INDEX codename.cn_blocking_drop")
	if err == nil || blocked > 2 || drop.waited < 300*time.Millisecond {
		t.Fatalf("the probe missed writers queued behind DROP INDEX: %v, %d writes, %+v", err, blocked, drop)
	}
	t.Logf("blocking controls: transactional CREATE INDEX held writers for %s, DROP INDEX behind a reader for %s",
		build.waited, drop.waited)
}

// holdReader opens a repeatable read transaction that has read the table and
// returns it with its backend. A concurrent build waits for its snapshot and a
// concurrent drop for its lock. The connection closes at cleanup, which ends a
// reader left open by a failure.
func (h *indexHarness) holdReader(t *testing.T, table string) (pgx.Tx, int32) {
	t.Helper()
	tx, err := connect(t, h.ctx, h.adminDSN).BeginTx(h.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	require(t, err)
	var pid int32
	var rows int64
	require(t, tx.QueryRow(h.ctx, "SELECT pg_catalog.pg_backend_pid(), count(*) FROM codename."+
		pgx.Identifier{table}.Sanitize()).Scan(&pid, &rows))
	return tx, pid
}

func (h *indexHarness) background(t *testing.T, timeout string, args ...string) <-chan error {
	t.Helper()
	done, finished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(finished)
		err := errors.New("goose stopped the test")
		defer func() { done <- err }()
		err = h.goose(timeout, args...)
	}()
	t.Cleanup(func() { <-finished })
	return done
}

// awaitMigrationWait returns once the open reader blocks the migrator
// backend. A step that finishes first did not wait for the reader, so it did
// not build or drop concurrently. A concurrent build also waits briefly for
// each writer, so only a wait on the reader's backend counts.
func (h *indexHarness) awaitMigrationWait(t *testing.T, done <-chan error, reader int32) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting bool
		require(t, h.admin.QueryRow(h.ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
			WHERE usename = 'migrator_login' AND state = 'active' AND $1 = ANY(pg_catalog.pg_blocking_pids(pid)))`,
			reader).Scan(&waiting))
		if waiting {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("Up finished without waiting for the open reader (%v)", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the migrator never waited for the open reader")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *indexHarness) awaitBackendWait(t *testing.T, pid int32) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting bool
		require(t, h.admin.QueryRow(h.ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
			WHERE pid = $1 AND wait_event_type = 'Lock')`, pid).Scan(&waiting))
		if waiting {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("backend %d never waited for a lock", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// awaitMigrationIdle returns once no migrator statement is running, so a
// cancelled concurrent DDL cannot finish after the reader ends.
func (h *indexHarness) awaitMigrationIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var active bool
		require(t, h.admin.QueryRow(h.ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
			WHERE usename = 'migrator_login' AND state = 'active')`).Scan(&active))
		if !active {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the interrupted migration statement kept running")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type writeLoad struct {
	parent   context.Context // the test deadline, which bounds closing the connections
	cancel   context.CancelFunc
	group    sync.WaitGroup
	once     sync.Once
	conns    []*pgx.Conn
	writes   atomic.Int64
	failures atomic.Int64
	slowest  atomic.Int64 // nanoseconds
	waited   atomic.Int64 // longest relation lock wait of a writer seen by the sampler, nanoseconds
	firstErr atomic.Value
}

type writeResult struct {
	writes, failures int64
	slowest, waited  time.Duration
	err              any
}

// startWrites starts writers that insert one row per transaction and a
// sampler that records how long any writer waits for a table or index lock.
func (h *indexHarness) startWrites(t *testing.T, ctx context.Context, table string, writers int) *writeLoad {
	t.Helper()
	statement, ok := indexWrites[table]
	if !ok {
		t.Fatalf("no write statement for %s", table)
	}
	writing, cancel := context.WithCancel(ctx)
	load := &writeLoad{parent: ctx, cancel: cancel}
	t.Cleanup(func() { load.stop() })
	pids := make([]int32, writers)
	for range writers + 1 {
		conn, err := pgx.Connect(ctx, h.adminDSN)
		require(t, err)
		load.conns = append(load.conns, conn)
	}
	for i, conn := range load.conns[:writers] {
		require(t, conn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pids[i]))
		_, err := conn.Exec(ctx, "SET session_replication_role = replica; SET lock_timeout = '5s'")
		require(t, err)
	}
	for i, conn := range load.conns[:writers] {
		first := int64(i+1)<<40 + 1
		load.group.Go(func() { load.write(writing, conn, statement, first) })
	}
	sampler := load.conns[writers]
	load.group.Go(func() { load.sample(writing, sampler, pids) })
	return load
}

// write inserts one row per transaction until the load stops.
func (load *writeLoad) write(ctx context.Context, conn *pgx.Conn, statement string, first int64) {
	for n := first; ; n++ {
		started := time.Now()
		_, err := conn.Exec(ctx, statement, n)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			load.fail(err)
		default:
			load.writes.Add(1)
			raise(&load.slowest, int64(time.Since(started)))
		}
	}
}

// sample records the longest time any writer has waited for a table or index lock.
func (load *writeLoad) sample(ctx context.Context, sampler *pgx.Conn, pids []int32) {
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
		raise(&load.waited, int64(waited*float64(time.Second)))
		time.Sleep(5 * time.Millisecond)
	}
}

func (load *writeLoad) fail(err error) {
	load.failures.Add(1)
	load.firstErr.CompareAndSwap(nil, err.Error())
}

func (load *writeLoad) awaitWrites(t *testing.T, count int64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for load.writes.Load() < count {
		if time.Now().After(deadline) || load.failures.Load() != 0 {
			t.Fatalf("writers stalled at %d of %d writes (%v)", load.writes.Load(), count, load.firstErr.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (load *writeLoad) stop() writeResult {
	load.once.Do(func() {
		load.cancel()
		load.group.Wait()
		for _, conn := range load.conns {
			_ = conn.Close(load.parent)
		}
	})
	return writeResult{writes: load.writes.Load(), failures: load.failures.Load(),
		slowest: time.Duration(load.slowest.Load()), waited: time.Duration(load.waited.Load()), err: load.firstErr.Load()}
}

func raise(target *atomic.Int64, value int64) {
	for current := target.Load(); value > current; current = target.Load() {
		if target.CompareAndSwap(current, value) {
			return
		}
	}
}

// The plan distribution gives organization A long histories, many audited
// operations and event sources, and four GitHub sources whose long delivery
// history has only a few pending deliveries.
const indexPlanData = `
BEGIN;
SET LOCAL session_replication_role = replica;
INSERT INTO codename.releases (org_id,project_id,environment_id,application_id,id,revision_id,generation,observed_generation,phase,created_at)
SELECT '` + indexOrg + `','` + indexProject + `','` + indexEnvironment + `','` + indexApplication + `',gen_random_uuid(),gen_random_uuid(),g,g,
    'Reconciled',now() - make_interval(secs => least(g, 1001))
FROM generate_series(1, 20000) g;
INSERT INTO codename.revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id,created_at)
SELECT '` + indexOrg + `','` + indexProject + `','` + indexEnvironment + `','` + indexApplication + `',gen_random_uuid(),sha256(int8send(g)),'{}',
    gen_random_uuid(),gen_random_uuid(),now() - make_interval(secs => least(g, 1001))
FROM generate_series(1, 20000) g;
INSERT INTO codename.domain_events (org_id,id,project_id,environment_id,event_type,source,occurred_at,payload)
SELECT '` + indexOrg + `',gen_random_uuid(),'` + indexProject + `','` + indexEnvironment + `','example.codename.release.checkpoint',
    'fixture/' || g % 200,now() - make_interval(secs => g),'{}'
FROM generate_series(1, 20000) g;
INSERT INTO codename.domain_events (org_id,id,project_id,environment_id,event_type,source,occurred_at,payload)
SELECT '` + indexOrg + `',gen_random_uuid(),'` + indexProject + `','` + indexEnvironment + `','example.codename.deployment.hold',
    'fixture/held',now() - make_interval(secs => g),'{}'
FROM generate_series(1, 3) g;
INSERT INTO codename.audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
SELECT '` + indexOrg + `',gen_random_uuid(),
    CASE WHEN g % 4 <> 0 THEN ('00000000-0000-4000-8000-' || lpad(to_hex(g % 2000), 12, '0'))::uuid END,
    gen_random_uuid(),'operation.step','completed','{}'
FROM generate_series(1, 20000) g;
INSERT INTO codename.audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
SELECT '` + indexOrg + `',gen_random_uuid(),'` + indexOperation + `',gen_random_uuid(),'operation.risk-escalated',
    'allowed','{"detail":"fixture"}'
FROM generate_series(1, 3) g;
INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
    scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,reason)
VALUES ('` + indexOrg + `','` + indexOperation + `','` + indexProject + `','` + indexEnvironment + `',gen_random_uuid(),sha256('fixture'),
    '` + indexActor + `','Application','` + indexApplication + `','planAppDeploy','environment','managed','` + indexActor + `',1,1,
    'Held','risk-escalated');
INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,
    private_key_version_id,webhook_secret_version_id)
SELECT '` + indexOrg + `',('00000000-0000-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,'fixture-' || g,'1','1',g::text,'main',
    gen_random_uuid(),gen_random_uuid()
FROM generate_series(1, 4) g;
INSERT INTO codename.webhook_deliveries (org_id,source_id,delivery_id,event_type,raw_body,signature_header,received_at,processed_at,verified)
SELECT '` + indexOrg + `',('00000000-0000-4000-8000-' || lpad(to_hex(4097 + g % 4), 12, '0'))::uuid,gen_random_uuid(),'push',int8send(g),
    'sha256=' || repeat('a', 64),now() - make_interval(secs => g),CASE WHEN g > 20 THEN now() - make_interval(secs => g - 1) END,g > 20
FROM generate_series(1, 20020) g;
ANALYZE codename.releases, codename.revisions, codename.domain_events, codename.audit_events, codename.operations,
    codename.source_connections, codename.webhook_deliveries;
COMMIT;`

type explainNode struct {
	Type      string        `json:"Node Type"`
	Index     string        `json:"Index Name"`
	IndexCond string        `json:"Index Cond"`
	Filter    string        `json:"Filter"`
	Rows      float64       `json:"Actual Rows"`
	Loops     float64       `json:"Actual Loops"`
	Removed   float64       `json:"Rows Removed by Filter"`
	Plans     []explainNode `json:"Plans"`
}

// checkPlans runs the generated query text as the application role with RLS
// and generic plans. Each query must read through its index and only a page of
// rows; times are logged, not asserted.
func (h *indexHarness) checkPlans(t *testing.T, root string, dsns map[string]string) {
	t.Helper()
	runSQLFixture(t, h.ctx, h.admin, dsns, "seed.sql")
	execute(t, h.ctx, h.admin, indexPlanData)
	scope := "'" + indexOrg + "','" + indexProject + "','" + indexEnvironment + "'"
	history := scope + ",'" + indexApplication + "',30,NULL"
	for _, query := range []struct{ relation, name, index string }{
		{"releases", "ReadReleases", "releases_history_keyset"},
		{"revisions", "ReadRevisions", "revisions_history"},
	} {
		h.checkIndexPlan(t, root, query.name, "codename_api", query.index, history+",NULL,NULL,now()", 30)
		var before time.Time
		var id string
		relation := pgx.Identifier{"codename", query.relation}.Sanitize()
		require(t, h.admin.QueryRow(h.ctx, "SELECT created_at,id::text FROM "+relation+
			" WHERE org_id=$1 AND application_id=$2 ORDER BY created_at DESC,id DESC OFFSET 19000 LIMIT 1",
			indexOrg, indexApplication).Scan(&before, &id))
		deep := fmt.Sprintf(",'%s','%s',now()", before.Format(time.RFC3339Nano), id)
		h.checkIndexPlan(t, root, query.name, "codename_api", query.index, history+deep, 30)
	}
	h.checkIndexPlan(t, root, "ReadDeploymentHold", "codename_api", "domain_events_source", scope+",'fixture/held'", 1)
	h.checkIndexPlan(t, root, "ReadOperationDetail", "codename_api", "audit_events_operation", "'"+indexOrg+"','"+indexOperation+"'", 1)
	h.checkIndexPlan(t, root, "LockGitHubDelivery", "codename_worker", "webhook_pending", "'"+indexOrg+"'", 1)
}

func (h *indexHarness) checkIndexPlan(t *testing.T, root, name, role, index, args string, wantRows float64) {
	t.Helper()
	plan, elapsed := h.explain(t, generatedQuery(t, root, name), role, args)
	read, used := rowsRead(plan, index)
	if plan.Rows != wantRows || !used || read < 1 || read > 100 {
		t.Fatalf("%s: index %s ran %t, %g output rows, %.0f index rows read; want %g output rows and up to 100 index rows (plan %+v)", name, index, used, plan.Rows, read, wantRows, plan)
	}
	t.Logf("%s as %s: %s, %.0f rows read, %.3f ms", name, role, index, read, elapsed)
}

func (h *indexHarness) explain(t *testing.T, query, role, args string) (explainNode, float64) {
	t.Helper()
	tx, err := h.admin.Begin(h.ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(h.ctx) }()
	for _, statement := range []string{
		"SET LOCAL ROLE " + pgx.Identifier{role}.Sanitize(),
		"SET LOCAL search_path = pg_catalog, codename",
		"SET LOCAL plan_cache_mode = force_generic_plan",
		"SELECT pg_catalog.set_config('app.org_id', '" + indexOrg + "', true)",
		"SELECT pg_catalog.set_config('app.installation_id', '" + indexInstallation + "', true)",
		"PREPARE cn_index_plan AS " + query,
	} {
		_, err := tx.Exec(h.ctx, statement)
		require(t, err)
	}
	var raw []byte
	err = tx.QueryRow(h.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE cn_index_plan("+args+")",
		pgx.QueryExecModeSimpleProtocol).Scan(&raw)
	_, deallocate := tx.Exec(h.ctx, "DEALLOCATE cn_index_plan")
	require(t, errors.Join(err, deallocate))
	var explained []struct {
		Plan          explainNode `json:"Plan"`
		ExecutionTime float64     `json:"Execution Time"`
	}
	require(t, json.Unmarshal(raw, &explained))
	if len(explained) != 1 {
		t.Fatalf("unexpected plan output: %s", raw)
	}
	return explained[0].Plan, explained[0].ExecutionTime
}

func rowsRead(node explainNode, index string) (float64, bool) {
	read, used := 0.0, node.Index == index && node.Loops > 0
	if used {
		read = (node.Rows + node.Removed) * node.Loops
	}
	for _, child := range node.Plans {
		childRead, childUsed := rowsRead(child, index)
		read, used = read+childRead, used || childUsed
	}
	return read, used
}

// generatedQuery returns the SQL that sqlc generated for a named query.
func generatedQuery(t *testing.T, root, name string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, "internal/gen/sql/*.sql.go"))
	require(t, err)
	marker := "const " + strings.ToLower(name[:1]) + name[1:] + " = `"
	for _, file := range files {
		if _, rest, found := strings.Cut(read(t, file), marker); found {
			query, _, _ := strings.Cut(rest, "`")
			return query
		}
	}
	t.Fatalf("no generated query %s", name)
	return ""
}
