//go:build linux && integration

package queue_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const installed = "v1.0.0"

func TestUPINV06UpgradeRetainsAcceptedWork(t *testing.T) {
	f := setup(t, "river")
	accepted := f.newOperation(t, 51, 1, false)
	blocked := f.newOperation(t, 52, 1, false)
	f.publish(t, accepted)
	running := workloadProbe(t)
	store, err := postgres.Open(f.ctx, f.dsns["recovery"], postgres.Recovery, 2)
	must(t, err)
	defer store.Close()

	now := time.Now()
	release := fixtureRelease{update.Release{Version: "v1.1.0", MinSafeVersion: installed, CompatibleUntil: now.Add(time.Hour)}}
	host := &upgradeHost{active: installed, journal: upgrade.Journal{Current: installed}, migrator: rawPool(t, f.ctx, f.dsns["migrator"], "migrator")}
	run := upgrade.Coordinator{Host: host, Fence: upgrade.DatabaseFence{Store: store, Installation: installation}, Now: func() time.Time { return now }}
	expect(t, run.Apply(f.ctx, release, false), errInjectedDDL)
	running()
	expect(t, f.accept(t, blocked, nil), errcode.PLATFORM002)
	expect(t, f.complete(f.ctx, accepted, holderA), postgres.ErrWritesLocked)

	must(t, run.Revert(f.ctx, release))
	running()
	verifyAcceptedWork(t, f, accepted)
	var audits int
	must(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM installation_audit WHERE installation_id=$1 AND action LIKE 'example.codename.upgrade.%'", installation.String()).Scan(&audits))
	if audits != 4 {
		t.Fatalf("upgrade and revert audit records = %d", audits)
	}
}

// P01 and P03: the production fence holds writes once and never begins under
// a restore or history-regression lock.
func TestUPINV06UpgradeFenceHoldsOnce(t *testing.T) {
	f := setup(t, "river")
	store, err := postgres.Open(f.ctx, f.dsns["recovery"], postgres.Recovery, 2)
	must(t, err)
	defer store.Close()
	fence := upgrade.DatabaseFence{Store: store, Installation: installation}
	first := upgrade.Audit{ID: ports.ID{6: 0x40, 8: 0x80, 15: 2}, Action: upgrade.Started, Version: "v1.1.0", Stage: "backup"}
	second := first
	second.ID[15] = 3
	var committed []uint64
	durable := func(xact uint64) error {
		committed = append(committed, xact)
		return nil
	}
	must(t, fence.Begin(f.ctx, first, false, durable))
	expect(t, fence.Begin(f.ctx, second, false, durable), postgres.ErrUpgradeFence)
	must(t, fence.Finish(f.ctx, first, false, durable))
	expect(t, fence.Finish(f.ctx, first, false, durable), postgres.ErrUpgradeFence)
	for _, lock := range []string{"restore_locked = true", "issuance_lock_reason = 'cp-history-regressed'"} {
		exec(t, f.ctx, f.admin, "UPDATE installations SET "+lock+" WHERE id=$1", installation.String())
		expect(t, fence.Begin(f.ctx, second, false, durable), postgres.ErrUpgradeFence)
		exec(t, f.ctx, f.admin, "UPDATE installations SET restore_locked = false, issuance_lock_reason = NULL WHERE id=$1", installation.String())
	}
	// R6DRO-001: PostgreSQL reports the recorded fence transaction while it
	// is open, after a failed record rolled it back, and after it committed.
	// An ID that this cluster has not assigned reads as aborted.
	var open uint64
	expect(t, fence.Begin(f.ctx, second, false, func(xact uint64) error {
		open = xact
		status, err := fence.Transaction(f.ctx, xact)
		if err != nil || status != upgrade.TransactionInProgress {
			return errors.Join(errors.New("the open fence transaction is not in progress"), err)
		}
		return errInjectedDDL
	}), errInjectedDDL)
	for xact, want := range map[uint64]upgrade.TransactionStatus{
		committed[0]: upgrade.TransactionCommitted, committed[1]: upgrade.TransactionCommitted,
		open: upgrade.TransactionAborted, open + 1<<32: upgrade.TransactionAborted,
	} {
		if status, err := fence.Transaction(f.ctx, xact); err != nil || status != want {
			t.Fatalf("transaction %d: %q %v; want %q", xact, status, err, want)
		}
	}
	if locked, err := fence.Locked(f.ctx); err != nil || locked {
		t.Fatalf("refused fence changes left a hold: %v %v", locked, err)
	}
	var audits int
	must(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM installation_audit WHERE installation_id=$1 AND action LIKE 'example.codename.upgrade.%'", installation.String()).Scan(&audits))
	if audits != 2 {
		t.Fatalf("refused fence changes were audited: %d", audits)
	}
}

func verifyAcceptedWork(t *testing.T, f *fixture, accepted ports.DispatchNotice) {
	t.Helper()
	f.worker.Close()
	worker, dispatcher, _ := openConsumer(t, f.ctx, f.dsns["worker"], f.kind)
	var effects atomic.Int32
	startConsumer(t, f.ctx, dispatcher, func(ctx context.Context, n ports.DispatchNotice) error {
		if n.OperationID != accepted.OperationID {
			return errors.New("operation identity changed during upgrade")
		}
		fence, err := worker.Acquire(ctx, key(n, holderB))
		if err != nil {
			return err
		}
		effects.Add(1)
		return worker.Complete(ctx, fence, result(fence, runtime.OutcomeObserved))
	})
	f.waitState(t, accepted, "completed", 1)
	_, err := worker.Acquire(f.ctx, key(accepted, holderA))
	expect(t, err, postgres.ErrAlreadyDone)
	if effects.Load() != 1 {
		t.Fatalf("effect count = %d", effects.Load())
	}
}

func workloadProbe(t *testing.T) func() {
	t.Helper()
	ctx, nodes := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "upgrade"), UnixSocket: true})
	engine, err := nodes[0].NewClient()
	must(t, err)
	t.Cleanup(func() { must(t, engine.Close()) })
	app, err := engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: "codename-upgrade-fixture-app", Image: nodes[0].ImageID, Config: &container.Config{Cmd: []string{"/bin/sleep", "300"}},
	})
	must(t, err)
	_, err = engine.ContainerStart(ctx, app.ID, client.ContainerStartOptions{})
	must(t, err)
	first, err := engine.ContainerInspect(ctx, app.ID, client.ContainerInspectOptions{})
	must(t, err)
	return func() {
		app, err := engine.ContainerInspect(ctx, app.ID, client.ContainerInspectOptions{})
		must(t, err)
		if app.Container.State == nil || !app.Container.State.Running || app.Container.State.StartedAt != first.Container.State.StartedAt {
			t.Fatal("application restarted or stopped during the CP transition")
		}
	}
}

var errInjectedDDL = errors.New("expand interrupted")

var upgradeCrashDriver = flag.Bool("queue-upgrade-crash-driver", false, "run the upgrade crash driver")

type upgradeCrashInput struct {
	Point, Journal, RecoveryDSN, MigratorDSN string
}

// R6DRO-001 on the production SQL fence: a driver process is killed while it
// commits the terminal event of a partial expand, after the audit row but
// before the attempt record (insert), after the durable record before COMMIT
// (record) and after COMMIT before the journal is settled (commit). The next
// run closes each attempt with exactly one terminal event.
func TestUPINV06TerminalAuditOnce(t *testing.T) {
	f := setup(t, "river")
	store, err := postgres.Open(f.ctx, f.dsns["recovery"], postgres.Recovery, 2)
	must(t, err)
	defer store.Close()
	fence := upgrade.DatabaseFence{Store: store, Installation: installation}
	release := fixtureRelease{update.Release{Version: "v1.1.0", MinSafeVersion: installed, CompatibleUntil: time.Now().Add(time.Hour)}}
	migrator := rawPool(t, f.ctx, f.dsns["migrator"], "migrator")
	path := privateTestExecutable(t)
	args := []string{"-test.run=^TestUpgradeCrashDriver$", "-queue-upgrade-crash-driver"}
	driver, err := execargv.Approve(execargv.Policy{
		Path: path, Directory: filepath.Dir(path), Timeout: 30 * time.Second, MaxOutput: 8192,
		AllowArgs: func(candidate []string) bool { return slices.Equal(candidate, args) },
	})
	must(t, err)
	for _, point := range []string{"insert", "record", "commit"} {
		dir := t.TempDir()
		must(t, os.Chmod(dir, 0o700))
		journal := filepath.Join(dir, "transition.json")
		input, err := json.Marshal(upgradeCrashInput{Point: point, Journal: journal,
			RecoveryDSN: f.dsns["recovery"], MigratorDSN: f.dsns["migrator"]})
		must(t, err)
		if _, err := driver.Run(f.ctx, input, args...); !execargv.ExitedByKill(err) {
			t.Fatalf("%s: the driver was not killed: %v", point, err)
		}
		run := upgrade.Coordinator{Host: &fileHost{upgradeHost: &upgradeHost{active: installed, migrator: migrator}, path: journal},
			Fence: fence, Now: time.Now}
		err = run.Apply(f.ctx, release, false)
		for deadline := time.Now().Add(10 * time.Second); errors.Is(err, upgrade.ErrInProgress) && time.Now().Before(deadline); {
			time.Sleep(50 * time.Millisecond)
			err = run.Apply(f.ctx, release, false)
		}
		expect(t, err, upgrade.ErrLocked)
		must(t, run.Revert(f.ctx, release))
	}
	rows, err := f.admin.Query(f.ctx, `SELECT request_id::text, action FROM installation_audit
		WHERE installation_id=$1 AND action LIKE 'example.codename.upgrade.%' ORDER BY id`, installation.String())
	must(t, err)
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ Request, Action string }])
	must(t, err)
	attempts := map[string][2]int{}
	for _, event := range events {
		counts := attempts[event.Request]
		if event.Action == upgrade.Started {
			counts[0]++
		} else {
			counts[1]++
		}
		attempts[event.Request] = counts
	}
	if len(attempts) != 6 {
		t.Fatalf("attempts: %v", attempts)
	}
	for request, counts := range attempts {
		if counts != [2]int{1, 1} {
			t.Fatalf("attempt %s has %d start and %d terminal audit rows", request, counts[0], counts[1])
		}
	}
}

// FV-R6D-001 on the production SQL fence: the driver dies after recording a
// partial expand's terminal transaction and before COMMIT, and an operator
// then releases the hold with SQL. Every run reports the mismatch and changes
// nothing. With the hold set back, the next run closes the attempt once and
// --revert releases the failed lock.
func TestUPINV06FenceChangedOutsideTheTool(t *testing.T) {
	f := setup(t, "river")
	store, err := postgres.Open(f.ctx, f.dsns["recovery"], postgres.Recovery, 2)
	must(t, err)
	defer store.Close()
	fence := upgrade.DatabaseFence{Store: store, Installation: installation}
	journal := upgradeCrashJournal(t, f, "record")
	run := upgrade.Coordinator{Host: &fileHost{upgradeHost: &upgradeHost{active: installed,
		migrator: rawPool(t, f.ctx, f.dsns["migrator"], "migrator")}, path: journal}, Fence: fence, Now: time.Now}
	release := fixtureRelease{update.Release{Version: "v1.1.0", MinSafeVersion: installed, CompatibleUntil: time.Now().Add(time.Hour)}}
	pending, err := os.ReadFile(journal)
	must(t, err)
	exec(t, f.ctx, f.admin, "UPDATE installations SET upgrade_failed_locked=false WHERE id=$1", installation.String())
	for name, call := range map[string]func() error{
		"apply":  func() error { return run.Apply(f.ctx, release, false) },
		"revert": func() error { return run.Revert(f.ctx, release) },
	} {
		err := untilSettled(call)
		raw, readErr := os.ReadFile(journal)
		locked, lockErr := fence.Locked(f.ctx)
		if !errors.Is(err, upgrade.ErrFenceMismatch) || readErr != nil || string(raw) != string(pending) || lockErr != nil || locked ||
			!slices.Equal(upgradeTrail(t, f), []string{"started@backup"}) {
			t.Fatalf("%s while the hold differs: %v; locked=%v %v; trail %v", name, err, locked, lockErr, upgradeTrail(t, f))
		}
	}
	exec(t, f.ctx, f.admin, "UPDATE installations SET upgrade_failed_locked=true WHERE id=$1", installation.String())
	expect(t, run.Apply(f.ctx, release, false), upgrade.ErrLocked)
	must(t, run.Revert(f.ctx, release))
	if trail := upgradeTrail(t, f); !slices.Equal(trail, []string{"started@backup", "failed@expand", "started@revert", "rolled_back@revert"}) {
		t.Fatalf("audit trail after the hold was set back: %v", trail)
	}
}

// upgradeCrashJournal runs the crash driver until it dies at point and returns
// the journal that the killed run left.
func upgradeCrashJournal(t *testing.T, f *fixture, point string) string {
	t.Helper()
	path := privateTestExecutable(t)
	args := []string{"-test.run=^TestUpgradeCrashDriver$", "-queue-upgrade-crash-driver"}
	driver, err := execargv.Approve(execargv.Policy{
		Path: path, Directory: filepath.Dir(path), Timeout: 30 * time.Second, MaxOutput: 8192,
		AllowArgs: func(candidate []string) bool { return slices.Equal(candidate, args) },
	})
	must(t, err)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	journal := filepath.Join(dir, "transition.json")
	input, err := json.Marshal(upgradeCrashInput{Point: point, Journal: journal, RecoveryDSN: f.dsns["recovery"], MigratorDSN: f.dsns["migrator"]})
	must(t, err)
	if _, err := driver.Run(f.ctx, input, args...); !execargv.ExitedByKill(err) {
		t.Fatalf("%s: the driver was not killed: %v", point, err)
	}
	return journal
}

// untilSettled repeats a run while the killed driver's fence transaction is
// still open, until PostgreSQL notices the closed connection.
func untilSettled(call func() error) error {
	err := call()
	for deadline := time.Now().Add(10 * time.Second); errors.Is(err, upgrade.ErrInProgress) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		err = call()
	}
	return err
}

// upgradeTrail lists the installation's upgrade audit events as action@stage.
func upgradeTrail(t *testing.T, f *fixture) []string {
	t.Helper()
	rows, err := f.admin.Query(f.ctx, `SELECT replace(action, 'example.codename.upgrade.', '') || '@' || (safe_fields->>'stage')
		FROM installation_audit WHERE installation_id=$1 AND action LIKE 'example.codename.upgrade.%' ORDER BY id`, installation.String())
	must(t, err)
	trail, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	return trail
}

func TestUpgradeCrashDriver(t *testing.T) {
	if !*upgradeCrashDriver {
		t.Skip("subprocess fixture")
	}
	var input upgradeCrashInput
	if json.NewDecoder(os.Stdin).Decode(&input) != nil {
		t.Fatal("invalid upgrade driver input")
	}
	ctx := t.Context()
	store, err := postgres.Open(ctx, input.RecoveryDSN, postgres.Recovery, 2)
	if err != nil {
		t.Fatal("could not open the recovery store")
	}
	defer store.Close()
	config, err := pgxpool.ParseConfig(input.MigratorDSN)
	if err != nil {
		t.Fatal("invalid migrator configuration")
	}
	config.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	config.ConnConfig.RuntimeParams["search_path"] = "codename,pg_catalog"
	migrator, err := pgxpool.NewWithConfig(ctx, config)
	must(t, err)
	defer migrator.Close()
	host := &fileHost{upgradeHost: &upgradeHost{active: installed, migrator: migrator}, path: input.Journal, kill: input.Point}
	run := upgrade.Coordinator{Host: host, Fence: upgrade.DatabaseFence{Store: store, Installation: installation}, Now: time.Now}
	release := fixtureRelease{update.Release{Version: "v1.1.0", MinSafeVersion: installed, CompatibleUntil: time.Now().Add(time.Hour)}}
	t.Fatalf("upgrade returned before the crash: %v", run.Apply(ctx, release, false))
}

// fileHost keeps upgradeHost's journal in a file that outlives a killed
// driver, which dies at kill while the terminal event commits.
type fileHost struct {
	*upgradeHost
	path, kill string
}

func (h *fileHost) Load() (upgrade.Journal, error) {
	raw, err := os.ReadFile(h.path)
	if errors.Is(err, os.ErrNotExist) {
		return upgrade.Journal{Current: installed}, nil
	}
	var j upgrade.Journal
	if err == nil {
		err = json.Unmarshal(raw, &j)
	}
	return j, err
}

func (h *fileHost) Save(j upgrade.Journal) error {
	recorded := j.Attempt.FinishXact != 0
	if (h.kill == "insert" && recorded) || (h.kill == "commit" && j.Attempt == (upgrade.Attempt{})) {
		killUpgradeDriver()
	}
	raw, err := json.Marshal(j)
	if err == nil {
		err = update.WriteFile(h.path, raw, 0o600)
	}
	if h.kill == "record" && recorded {
		killUpgradeDriver()
	}
	return err
}

func killUpgradeDriver() {
	if process, err := os.FindProcess(os.Getpid()); err == nil {
		_ = process.Kill()
	}
}

// upgradeHost applies part of an expand through the migrator role and then
// fails, so that the prior binary must keep working on the expanded schema.
type upgradeHost struct {
	active   string
	staged   []byte
	journal  upgrade.Journal
	migrator *pgxpool.Pool
}

func (h *upgradeHost) ActiveDigest() ([32]byte, error)            { return sha256.Sum256([]byte(h.active)), nil }
func (h *upgradeHost) Activate(data []byte) error                 { h.active = string(data); return nil }
func (h *upgradeHost) Load() (upgrade.Journal, error)             { return h.journal, nil }
func (h *upgradeHost) Save(value upgrade.Journal) error           { h.journal = value; return nil }
func (h *upgradeHost) Step(context.Context, string, string) error { return nil }
func (h *upgradeHost) Stage(binary []byte) error                  { h.staged = binary; return nil }
func (h *upgradeHost) Expand(ctx context.Context, target upgrade.Target) error {
	if sha256.Sum256(h.staged) != target.Digest {
		return errors.New("expand outside the verified candidate")
	}
	if _, err := h.migrator.Exec(ctx, "ALTER TABLE operations ADD COLUMN IF NOT EXISTS upgrade_probe integer"); err != nil {
		return err
	}
	return errInjectedDDL
}

type fixtureRelease struct{ release update.Release }

func (v fixtureRelease) Latest() update.Release { return v.release }
func (v fixtureRelease) Digest(version string) ([32]byte, error) {
	return sha256.Sum256([]byte(version)), nil
}
func (v fixtureRelease) Download(_ context.Context, version string, _ *update.Pin) ([]byte, error) {
	return []byte(version), nil
}
