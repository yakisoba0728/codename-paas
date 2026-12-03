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
	host := &upgradeHost{active: installed, journal: upgrade.Journal{Current: installed}}
	run := upgrade.Coordinator{Host: host, Fence: fixtureFence{store}, Now: func() time.Time { return now }}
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

type fixtureFence struct{ store *postgres.Store }

func (f fixtureFence) Locked(ctx context.Context) (bool, error) {
	return f.store.UpgradeLocked(ctx, installation)
}
func (f fixtureFence) Begin(ctx context.Context, a upgrade.Audit, locked bool) error {
	return f.store.SetUpgradeFence(ctx, installation, a.ID, a.Action, a.Version, a.Stage, locked, true, true)
}
func (f fixtureFence) Finish(ctx context.Context, a upgrade.Audit, locked bool) error {
	return f.store.SetUpgradeFence(ctx, installation, a.ID, a.Action, a.Version, a.Stage, true, locked, false)
}

func (f fixtureFence) Reject(ctx context.Context, a upgrade.Audit) error {
	return f.store.RecordUpgradeRejection(ctx, installation, a.ID, a.Action, a.Version, a.Stage)
}

var errInjectedDDL = errors.New("expand interrupted")

type upgradeHost struct {
	active  string
	journal upgrade.Journal
}

func (h *upgradeHost) ActiveDigest() ([32]byte, error)  { return sha256.Sum256([]byte(h.active)), nil }
func (h *upgradeHost) Activate(data []byte) error       { h.active = string(data); return nil }
func (h *upgradeHost) Load() (upgrade.Journal, error)   { return h.journal, nil }
func (h *upgradeHost) Save(value upgrade.Journal) error { h.journal = value; return nil }
func (h *upgradeHost) Step(_ context.Context, step, _ string) error {
	if step == "expand" {
		return errInjectedDDL
	}
	return nil
}

type fixtureRelease struct{ release update.Release }

func (v fixtureRelease) Latest() update.Release { return v.release }
func (v fixtureRelease) Digest(version string) ([32]byte, error) {
	return sha256.Sum256([]byte(version)), nil
}
func (v fixtureRelease) Download(_ context.Context, version string, _ *update.Pin) ([]byte, error) {
	return []byte(version), nil
}
