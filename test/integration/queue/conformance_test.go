//go:build integration

package queue_test

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func TestDispatcherConformance(t *testing.T) {
	for _, kind := range []string{"reference", "river"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			t.Log("PERF_QR_SETUP QR-02")
			f := setup(t, kind)
			t.Log("PERF_QR_STARTED QR-02")
			t.Run("outbox rollback, due scan and duplicate publication", f.atomicPublish)
			t.Run("two consumers and lease compare-and-swap", f.concurrent)
			t.Run("transient error and lost acknowledgement", f.retry)
			t.Run("long step renewal and cancellation", f.cancel)
			t.Run("effect unknown holds work", f.unknown)
			t.Run("gateway ACL and verified receipts", f.receipts)
			t.Run("SIGKILL then restarted consumer", f.kill)
			t.Run("trust generation and recovery lock", f.recover)
		})
	}
}

func (f *fixture) atomicPublish(t *testing.T) {
	n := f.newOperation(t, 1, 1, false)
	rollback := errors.New("fixture rollback")
	expect(t, f.accept(t, n, rollback), rollback)
	org, batch, err := f.worker.NextDispatchBatch(f.ctx, time.Second)
	must(t, err)
	if org != (ports.ID{}) || batch != nil {
		t.Fatal("rolled-back outbox or organization schedule survived")
	}
	must(t, f.accept(t, n, nil))
	org, batch, err = f.worker.NextDispatchBatch(f.ctx, time.Second)
	must(t, err)
	if org != orgA || len(batch) != 1 || batch[0] != n.DispatchRef {
		t.Fatalf("unexpected dispatch batch: %v", batch)
	}
	expect(t, f.binder.WithDispatchTx(f.ctx, n.DispatchRef, func(ctx context.Context, tx ports.DispatchTx) error {
		locked, err := tx.LockPending(ctx)
		if err != nil {
			return err
		}
		if err := tx.Enqueue(ctx, locked); err != nil {
			return err
		}
		return rollback
	}), rollback)
	if err := f.binder.WithDispatchTx(f.ctx, n.DispatchRef, func(ctx context.Context, tx ports.DispatchTx) error {
		locked, err := tx.LockPending(ctx)
		if err != nil {
			return err
		}
		return tx.Enqueue(ctx, locked)
	}); err == nil {
		t.Fatal("binder allowed a commit without publication")
	}
	if count, _, _ := f.jobs(t, n); count != 0 {
		t.Fatal("rolled-back delivery survived")
	}
	exec(t, f.ctx, f.admin, "UPDATE outbox SET visible_at=clock_timestamp()+interval '1 day' WHERE id=$1", n.OutboxID.String())
	must(t, f.dispatcher.Dispatch(f.ctx, n.DispatchRef))
	if count, _, _ := f.jobs(t, n); count != 0 {
		t.Fatal("future delivery was published")
	}
	exec(t, f.ctx, f.admin, "UPDATE outbox SET visible_at=clock_timestamp() WHERE id=$1", n.OutboxID.String())
	errs := make(chan error, 2)
	var wait sync.WaitGroup
	for range cap(errs) {
		wait.Go(func() { errs <- f.dispatcher.Dispatch(f.ctx, n.DispatchRef) })
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	exec(t, f.ctx, f.admin, "UPDATE outbox SET published_at=NULL WHERE id=$1", n.OutboxID.String())
	must(t, f.dispatcher.Dispatch(f.ctx, n.DispatchRef))
	if count, _, _ := f.jobs(t, n); count != 1 {
		t.Fatalf("duplicate jobs: %d", count)
	}
	startConsumer(t, f.ctx, f.dispatcher, func(ctx context.Context, n ports.DispatchNotice) error {
		return f.complete(ctx, n, holderA)
	})
	f.waitState(t, n, "completed", 1)
}

func expect(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func startConsumer(t *testing.T, root context.Context, d ports.Dispatcher, handler ports.DispatchHandler) {
	t.Helper()
	ctx, cancel := context.WithCancel(root)
	stopped := make(chan error, 1)
	go func() { stopped <- d.Consume(ctx, handler) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-stopped:
			must(t, err)
		case <-time.After(7 * time.Second):
			t.Error("consumer failed to stop")
		}
	})
}

func waitUntil(t *testing.T, timeout time.Duration, check func() bool) {
	t.Helper()
	limit := time.NewTimer(timeout)
	defer limit.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for !check() {
		select {
		case <-limit.C:
			t.Fatal("deadline waiting for fixture state")
		case <-ticker.C:
		}
	}
}

func (f *fixture) waitState(t *testing.T, n ports.DispatchNotice, want string, attempts int) {
	t.Helper()
	waitUntil(t, 65*time.Second, func() bool {
		count, state, actual := f.jobs(t, n)
		if state == want && (count != 1 || actual != attempts) {
			t.Fatalf("queue state: count=%d state=%s attempt=%d, want attempt=%d", count, state, actual, attempts)
		}
		return state == want
	})
}

func key(n ports.DispatchNotice, holder ports.ID) ports.StepKey {
	return ports.StepKey{OrganizationID: n.OrganizationID, OperationID: n.OperationID,
		Step: n.Step, HolderID: holder, TrustGeneration: n.TrustGeneration}
}

func result(fence ports.LeaseFence, outcome runtime.Outcome) ports.StepReceipt {
	return ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: outcome}}
}

func (f *fixture) complete(ctx context.Context, n ports.DispatchNotice, holder ports.ID) error {
	fence, err := f.worker.Acquire(ctx, key(n, holder))
	if err != nil {
		return err
	}
	return f.worker.Complete(ctx, fence, result(fence, runtime.OutcomeObserved))
}

func (f *fixture) publish(t *testing.T, n ports.DispatchNotice) {
	t.Helper()
	must(t, f.accept(t, n, nil))
	must(t, f.dispatcher.Dispatch(f.ctx, n.DispatchRef))
}

func (f *fixture) concurrent(t *testing.T) {
	a := f.newOperation(t, 2, 1, false)
	b := f.newOperation(t, 3, 1, false)
	f.publish(t, a)
	f.publish(t, b)
	entered := make(chan ports.LeaseFence, 2)
	release := make(chan struct{})
	for _, holder := range []ports.ID{holderA, holderB} {
		_, d, _ := openConsumer(t, f.ctx, f.dsns["worker"], f.kind)
		startConsumer(t, f.ctx, d, func(ctx context.Context, n ports.DispatchNotice) error {
			fence, err := f.worker.Acquire(ctx, key(n, holder))
			if err != nil {
				return err
			}
			entered <- fence
			select {
			case <-release:
				return f.worker.Complete(ctx, fence, result(fence, runtime.OutcomeObserved))
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	read := func() ports.LeaseFence {
		select {
		case fence := <-entered:
			return fence
		case <-time.After(10 * time.Second):
			t.Fatal("two consumers did not acquire different work")
			return ports.LeaseFence{}
		}
	}
	first, second := read(), read()
	if first.Key.OperationID == second.Key.OperationID || first.Key.HolderID == second.Key.HolderID {
		t.Fatal("expected distinct holders and work")
	}
	other := first.Key
	other.HolderID = second.Key.HolderID
	_, err := f.worker.Acquire(f.ctx, other)
	expect(t, err, postgres.ErrLeaseBusy)
	brute := first
	brute.Token++
	_, err = f.worker.Renew(f.ctx, brute)
	expect(t, err, postgres.ErrFenceLost)
	wrongDigest := first
	wrongDigest.WorkDigest[0] ^= 1
	expect(t, f.worker.Complete(f.ctx, wrongDigest, result(wrongDigest, runtime.OutcomeObserved)), postgres.ErrFenceLost)
	close(release)
	f.waitState(t, a, "completed", 1)
	f.waitState(t, b, "completed", 1)
}

func (f *fixture) retry(t *testing.T) {
	n := f.newOperation(t, 4, 1, false)
	f.publish(t, n)
	var calls atomic.Int32
	startConsumer(t, f.ctx, f.dispatcher, func(ctx context.Context, got ports.DispatchNotice) error {
		switch calls.Add(1) {
		case 1:
			return errcode.PLATFORM002
		case 2:
			if err := f.complete(ctx, got, holderA); err != nil {
				return err
			}
			return errcode.PLATFORM002
		default:
			return f.complete(ctx, got, holderB)
		}
	})
	f.waitState(t, n, "completed", 3)
	if calls.Load() != 3 || f.fence(t, n) != 1 {
		t.Fatalf("deliveries=%d, leases=%d", calls.Load(), f.fence(t, n))
	}
}

func (f *fixture) fence(t *testing.T, n ports.DispatchNotice) int64 {
	t.Helper()
	var token int64
	must(t, f.admin.QueryRow(f.ctx, "SELECT lease_fence FROM operation_steps WHERE org_id=$1 AND operation_id=$2",
		n.OrganizationID.String(), ports.ID(n.OperationID).String()).Scan(&token))
	return token
}

func (f *fixture) state(t *testing.T, n ports.DispatchNotice) (bool, string) {
	t.Helper()
	var completed bool
	var phase string
	must(t, f.admin.QueryRow(f.ctx, `SELECT s.completed_at IS NOT NULL, o.phase::text FROM operation_steps s
		JOIN operations o ON (o.org_id,o.id)=(s.org_id,s.operation_id)
		WHERE s.org_id=$1 AND s.operation_id=$2`, n.OrganizationID.String(), ports.ID(n.OperationID).String()).Scan(&completed, &phase))
	return completed, phase
}

func (f *fixture) cancel(t *testing.T) {
	n := f.newOperation(t, 5, 1, false)
	f.publish(t, n)
	started := make(chan ports.LeaseFence, 1)
	handler := operations.StepHandler{
		Leases: f.worker, HolderID: holderA, RenewEvery: 600 * time.Millisecond,
		Execute: func(ctx context.Context, fence ports.LeaseFence) (ports.StepReceipt, error) {
			started <- fence
			<-ctx.Done()
			return ports.StepReceipt{}, ctx.Err()
		},
	}
	startConsumer(t, f.ctx, f.dispatcher, handler.Handle)
	var original ports.LeaseFence
	select {
	case original = <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("step never started")
	}
	waitUntil(t, 3*time.Second, func() bool {
		return time.Now().After(original.ExpiresAt)
	})
	_, err := f.worker.Acquire(f.ctx, key(n, holderB))
	expect(t, err, postgres.ErrLeaseBusy)
	api := rawPool(t, f.ctx, f.dsns["api"], "api")
	must(t, pgx.BeginFunc(f.ctx, api, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, "SELECT set_config('app.org_id',$1,true)", orgA.String()); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, "UPDATE operations SET cancel_requested_at=clock_timestamp() WHERE id=$1", ports.ID(n.OperationID).String())
		return err
	}))
	f.waitState(t, n, "cancelled", 1)
	expect(t, f.worker.Complete(f.ctx, original, result(original, runtime.OutcomeObserved)), errcode.WORK003)
	if completed, _ := f.state(t, n); completed {
		t.Fatal("cancelled work advanced")
	}
}

func (f *fixture) unknown(t *testing.T) {
	n := f.newOperation(t, 6, 1, false)
	f.publish(t, n)
	handler := operations.StepHandler{
		Leases: f.worker, HolderID: holderA, RenewEvery: time.Second,
		Execute: func(_ context.Context, fence ports.LeaseFence) (ports.StepReceipt, error) {
			return result(fence, runtime.OutcomeUnknown), nil
		},
	}
	startConsumer(t, f.ctx, f.dispatcher, handler.Handle)
	f.waitState(t, n, "completed", 1)
	if completed, phase := f.state(t, n); completed || phase != "Held" {
		t.Fatalf("unknown effect state: completed=%v phase=%s", completed, phase)
	}
	_, err := f.worker.Acquire(f.ctx, key(n, holderB))
	expect(t, err, errcode.WORK002)
}

var childConfig = flag.String("queue-child-config", "", "queue worker fixture path")

func TestCrashedConsumerChild(t *testing.T) {
	if *childConfig == "" {
		t.Skip("spawned by the crash case")
	}
	dsn := file(t, *childConfig)
	kind := filepath.Base(*childConfig)
	store, dispatcher, _ := openConsumer(t, t.Context(), dsn, kind)
	handler := operations.StepHandler{
		Leases: store, HolderID: holderA, RenewEvery: 600 * time.Millisecond,
		Execute: func(ctx context.Context, _ ports.LeaseFence) (ports.StepReceipt, error) {
			<-ctx.Done()
			return ports.StepReceipt{}, ctx.Err()
		},
	}
	must(t, dispatcher.Consume(t.Context(), handler.Handle))
}

func (f *fixture) kill(t *testing.T) {
	n := f.newOperation(t, 7, 1, false)
	f.publish(t, n)
	config := filepath.Join(t.TempDir(), f.kind)
	must(t, os.WriteFile(config, []byte(f.dsns["worker"]), 0600))
	path := privateTestExecutable(t)
	args := []string{"-test.run=^TestCrashedConsumerChild$", "-queue-child-config=" + config}
	child, err := execargv.Approve(execargv.Policy{
		Path: path, Directory: filepath.Dir(path), Timeout: 30 * time.Second, MaxOutput: 8192,
		AllowArgs: func(v []string) bool { return len(v) == 2 && v[0] == args[0] && v[1] == args[1] },
	})
	must(t, err)
	ctx, crash := context.WithCancel(f.ctx)
	defer crash()
	done := make(chan error, 1)
	go func() { _, err := child.Run(ctx, nil, args...); done <- err }()
	f.waitState(t, n, "running", 1)
	waitUntil(t, 4*time.Second, func() bool { return f.fence(t, n) == 1 })
	var originalExpiry time.Time
	must(t, f.admin.QueryRow(f.ctx, "SELECT lease_expires_at FROM operation_steps WHERE operation_id=$1",
		ports.ID(n.OperationID).String()).Scan(&originalExpiry))
	waitUntil(t, 3*time.Second, func() bool { return time.Now().After(originalExpiry) })
	var renewed bool
	must(t, f.admin.QueryRow(f.ctx, "SELECT lease_expires_at > clock_timestamp() FROM operation_steps WHERE operation_id=$1",
		ports.ID(n.OperationID).String()).Scan(&renewed))
	if !renewed {
		t.Fatal("child did not retain the lease past the original expiry")
	}
	if count, state, attempt := f.jobs(t, n); count != 1 || state != "running" || attempt != 1 {
		t.Fatalf("delivery was not running at SIGKILL: count=%d state=%s attempt=%d", count, state, attempt)
	}
	start := time.Now()
	crash()
	select {
	case err := <-done:
		expect(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("SIGKILL did not terminate consumer")
	}
	restarted, d, _ := openConsumer(t, f.ctx, f.dsns["worker"], f.kind)
	startConsumer(t, f.ctx, d, func(ctx context.Context, got ports.DispatchNotice) error {
		fence, err := restarted.Acquire(ctx, key(got, holderB))
		if err != nil {
			return err
		}
		return restarted.Complete(ctx, fence, result(fence, runtime.OutcomeObserved))
	})
	f.waitState(t, n, "completed", 2)
	if f.fence(t, n) != 2 {
		t.Fatal("redelivery did not advance the lease fence exactly once")
	}
	t.Logf("SIGKILL to redelivery and commit: %s (4s job timeout, 5s rescue)", time.Since(start).Round(time.Millisecond))
}

func (f *fixture) recover(t *testing.T) {
	n := f.newOperation(t, 8, 1, false)
	fence, err := f.worker.Acquire(f.ctx, key(n, holderA))
	must(t, err)
	setTrust := func(query string) {
		t.Helper()
		recovery := rawPool(t, f.ctx, f.dsns["recovery"], "recovery")
		must(t, pgx.BeginFunc(f.ctx, recovery, func(tx pgx.Tx) error {
			if _, err := tx.Exec(f.ctx, `SELECT set_config('app.installation_id',$1,true),
				pg_advisory_xact_lock(hashtextextended('codename.trust:' || $1, 0))`, installation.String()); err != nil {
				return err
			}
			_, err := tx.Exec(f.ctx, query)
			return err
		}))
	}
	setTrust("UPDATE installations SET restore_locked=true")
	_, err = f.worker.Renew(f.ctx, fence)
	expect(t, err, postgres.ErrWritesLocked)
	setTrust("UPDATE installations SET restore_locked=false, trust_generation=2")
	_, err = f.worker.Renew(f.ctx, fence)
	expect(t, err, errcode.AGENT003)
	expect(t, f.worker.Complete(f.ctx, fence, result(fence, runtime.OutcomeObserved)), errcode.AGENT003)
	f.publish(t, n)
	fresh := f.newOperation(t, 9, 2, false)
	f.publish(t, fresh)
	startConsumer(t, f.ctx, f.dispatcher, func(ctx context.Context, got ports.DispatchNotice) error {
		return f.complete(ctx, got, holderB)
	})
	f.waitState(t, n, "cancelled", 1)
	f.waitState(t, fresh, "completed", 1)
}

func privateTestExecutable(t *testing.T) string {
	t.Helper()
	source, err := os.Executable()
	must(t, err)
	input, err := os.Open(source)
	must(t, err)
	defer func() { _ = input.Close() }()
	dir, err := os.MkdirTemp("", "cn-queue-crash-")
	must(t, err)
	t.Cleanup(func() { must(t, os.RemoveAll(dir)) })
	path := filepath.Join(dir, "queue.test")
	output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	must(t, err)
	_, copyErr := io.Copy(output, input)
	must(t, errors.Join(copyErr, output.Close()))
	return path
}
