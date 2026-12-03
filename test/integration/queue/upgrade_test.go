//go:build linux && integration

package queue_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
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
	must(t, fence.Begin(f.ctx, first, false))
	expect(t, fence.Begin(f.ctx, second, false), postgres.ErrUpgradeFence)
	must(t, fence.Finish(f.ctx, first, false))
	expect(t, fence.Finish(f.ctx, first, false), postgres.ErrUpgradeFence)
	for _, lock := range []string{"restore_locked = true", "issuance_lock_reason = 'cp-history-regressed'"} {
		exec(t, f.ctx, f.admin, "UPDATE installations SET "+lock+" WHERE id=$1", installation.String())
		expect(t, fence.Begin(f.ctx, second, false), postgres.ErrUpgradeFence)
		exec(t, f.ctx, f.admin, "UPDATE installations SET restore_locked = false, issuance_lock_reason = NULL WHERE id=$1", installation.String())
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
