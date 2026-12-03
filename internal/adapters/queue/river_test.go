package queue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
)

type testBinder struct{ tx *testDispatchTx }

func (b testBinder) WithDispatchTx(ctx context.Context, _ ports.DispatchRef, run func(context.Context, ports.DispatchTx) error) error {
	return run(ctx, b.tx)
}

type testDispatchTx struct {
	notice    ports.DispatchNotice
	lockErr   error
	insertErr error
	published bool
}

func (tx *testDispatchTx) LockPending(context.Context) (ports.DispatchNotice, error) {
	return tx.notice, tx.lockErr
}
func (tx *testDispatchTx) Enqueue(context.Context, ports.DispatchNotice) error {
	return tx.insertErr
}
func (tx *testDispatchTx) MarkPublished(context.Context) error {
	tx.published = true
	return nil
}

func TestPublisherOrdersWrites(t *testing.T) {
	errFixture := errors.New("delivery failed")
	notice := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OutboxID: ports.ID{1}}}
	for _, tc := range []struct {
		tx   testDispatchTx
		want error
		done bool
	}{
		{testDispatchTx{}, nil, false},
		{testDispatchTx{lockErr: errFixture}, errFixture, false},
		{testDispatchTx{notice: notice, insertErr: errFixture}, errFixture, false},
		{testDispatchTx{notice: notice}, nil, true},
	} {
		err := Publish(t.Context(), testBinder{&tc.tx}, notice.DispatchRef)
		if !errors.Is(err, tc.want) || tc.tx.published != tc.done {
			t.Fatalf("dispatch error=%v published=%v", err, tc.tx.published)
		}
	}
}

type deliveryDone struct{}

func (deliveryDone) Error() string          { return "already done" }
func (deliveryDone) DeliveryComplete() bool { return true }

type delayDelivery struct{}

func (delayDelivery) Error() string             { return "try later" }
func (delayDelivery) RetryAfter() time.Duration { return time.Second }

func TestRiverDeliveryDisposition(t *testing.T) {
	for _, tc := range []struct {
		input error
		want  error
	}{
		{nil, nil}, {deliveryDone{}, nil}, {errcode.WORK002, nil},
		{delayDelivery{}, &river.JobSnoozeError{}}, {errcode.WORK003, &river.JobCancelError{}},
		{errcode.AGENT003, &river.JobCancelError{}}, {errcode.RES001, &river.JobCancelError{}},
		{errors.New("private details"), errcode.PLATFORM001},
	} {
		args := stepDelivery{OrgID: ports.ID{1}, OutboxID: ports.ID{2}, OperationID: ports.ID{3}, Step: 4, Generation: 5}
		w := stepWorker{handle: func(_ context.Context, n ports.DispatchNotice) error {
			if n.OrganizationID != args.OrgID || n.OutboxID != args.OutboxID ||
				ports.ID(n.OperationID) != args.OperationID || n.Step != args.Step || n.TrustGeneration != args.Generation {
				t.Fatal("dispatch notice lost its scope")
			}
			return tc.input
		}}
		err := w.Work(t.Context(), &river.Job[stepDelivery]{Args: args})
		var snooze *river.JobSnoozeError
		var cancel *river.JobCancelError
		switch {
		case errors.As(tc.want, &snooze):
			if !errors.As(err, &snooze) || snooze.Duration != time.Second {
				t.Fatalf("expected one-second snooze: %v", err)
			}
		case errors.As(tc.want, &cancel):
			if !errors.As(err, &cancel) {
				t.Fatalf("expected queued cancellation: %v", err)
			}
		default:
			if !errors.Is(err, tc.want) {
				t.Fatalf("work error=%v want=%v", err, tc.want)
			}
		}
	}
}

type fixtureExecutorUnavailable struct{}

func (fixtureExecutorUnavailable) Error() string             { return "executor unavailable" }
func (fixtureExecutorUnavailable) ExecutorUnavailable() bool { return true }

func TestExecutorWaitRecordsBackoffAndStops(t *testing.T) {
	args := stepDelivery{OrgID: ports.ID{1}, OperationID: ports.ID{2}, Step: 1, Generation: 3}
	for _, test := range []struct {
		metadata string
		want     time.Duration
	}{
		{`{"snoozes":18}`, time.Minute},
		{`{"snoozes":2}`, 15 * time.Minute},
		{`{}`, 0},
	} {
		job := &river.Job[stepDelivery]{Args: args, JobRow: &rivertype.JobRow{Metadata: []byte(test.metadata)}}
		recorded := false
		w := stepWorker{
			handle: func(context.Context, ports.DispatchNotice) error { return fixtureExecutorUnavailable{} },
			recordExecutorWait: func(_ context.Context, notice ports.DispatchNotice) (time.Duration, error) {
				recorded = notice == args.notice()
				return test.want, nil
			},
		}
		err := w.Work(t.Context(), job)
		if !recorded {
			t.Fatalf("wait state was not recorded for %s", test.metadata)
		}
		if test.want == 0 {
			if err != nil {
				t.Fatalf("exhausted executor wait returned %v", err)
			}
		} else {
			var snooze *river.JobSnoozeError
			if !errors.As(err, &snooze) || snooze.Duration != test.want {
				t.Fatalf("executor wait %s returned %v", test.metadata, err)
			}
		}
	}
}

type canceledTx struct{ pgx.Tx }

func (canceledTx) Conn() *pgx.Conn { return nil }
func (canceledTx) QueryRow(context.Context, string, ...any) pgx.Row {
	return canceledRow{}
}

type canceledRow struct{}

func (canceledRow) Scan(...any) error { return context.Canceled }

func TestRiverUsesSuppliedTransaction(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://fixture@127.0.0.1:1/fixture")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ref := ports.DispatchRef{OrganizationID: ports.ID{1}, OutboxID: ports.ID{2}}
	binder := testBinder{tx: &testDispatchTx{}}
	newBinder := func(func(context.Context, pgx.Tx, ports.DispatchNotice) error) ports.TxBinder { return binder }
	r, err := NewRiver(pool, newBinder, RiverConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if r.config.JobTimeout != 22*time.Minute || r.config.RescueStuckJobsAfter != 23*time.Minute {
		t.Fatal("unexpected production delivery budgets")
	}
	if err := r.Dispatch(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	if err := r.Enqueue(t.Context(), canceledTx{}, ports.DispatchNotice{DispatchRef: ref}); !errors.Is(err, context.Canceled) {
		t.Fatalf("insert did not use supplied transaction: %v", err)
	}
	if _, err := NewRiver(pool, newBinder, RiverConfig{JobTimeout: time.Minute, RescueStuckJobsAfter: time.Second}); !errors.Is(err, errcode.REQ006) {
		t.Fatal("unsafe rescue duration accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.Consume(ctx, nil); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("missing consumer accepted: %v", err)
	}
	if err := r.Consume(ctx, func(context.Context, ports.DispatchNotice) error { return nil }); err != nil {
		t.Fatal(err)
	}
	callback := func(context.Context) error {
		t.Error("a cancelled River client started a periodic job")
		return nil
	}
	periodic, err := NewRiver(pool, newBinder, RiverConfig{
		RetainWebhooks: callback, ProcessWebhooks: callback, CollectRegistryImages: callback,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := periodic.Consume(ctx, func(context.Context, ports.DispatchNotice) error { return nil }); err != nil {
		t.Fatalf("periodic jobs prevented clean cancellation: %v", err)
	}
	if err := Migrate(ctx, nil); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("missing migrator accepted: %v", err)
	}
	if err := Migrate(ctx, pool); err == nil {
		t.Fatal("cancelled migration succeeded")
	}
}

func TestRiverRegistersOnlyConfiguredPeriodicJobs(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://fixture@127.0.0.1:1/fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	callback := func(context.Context) error { return nil }
	jobs := []struct {
		args   river.JobArgs
		kind   string
		enable func(*RiverConfig)
	}{
		{webhookRetention{}, "webhook.retention", func(c *RiverConfig) { c.RetainWebhooks = callback }},
		{webhookProcess{}, "webhook.process", func(c *RiverConfig) { c.ProcessWebhooks = callback }},
		{registryCollection{}, "registry.collect", func(c *RiverConfig) { c.CollectRegistryImages = callback }},
	}
	for _, enabled := range jobs {
		t.Run(enabled.kind, func(t *testing.T) {
			r := River{driver: riverpgxv5.New(pool), config: RiverConfig{
				Concurrency: 1, JobTimeout: defaultJobTTL, RescueStuckJobsAfter: defaultRescue,
			}}
			enabled.enable(&r.config)
			config := r.consumerConfig(func(context.Context, ports.DispatchNotice) error { return nil })
			if len(config.PeriodicJobs) != 1 {
				t.Fatalf("scheduled %d jobs, want 1", len(config.PeriodicJobs))
			}
			client, err := river.NewClient(r.driver, config)
			if err != nil {
				t.Fatal(err)
			}
			for _, job := range jobs {
				if got := job.args.Kind(); got != job.kind {
					t.Fatalf("persisted job kind = %q, want %q", got, job.kind)
				}
				checkRiverWorkerRegistration(t, client, job.args, job.kind == enabled.kind)
			}
		})
	}
}

func checkRiverWorkerRegistration(t *testing.T, client *river.Client[pgx.Tx], args river.JobArgs, registered bool) {
	t.Helper()
	_, err := client.InsertTx(t.Context(), canceledTx{}, args, nil)
	var unknown *river.UnknownJobKindError
	if registered && !errors.Is(err, context.Canceled) || !registered && !errors.As(err, &unknown) {
		t.Fatalf("registered=%v, job=%s: unexpected insert result: %v", registered, args.Kind(), err)
	}
}

func TestRiverPeriodicWorkerRunsCallbackAndSanitizesErrors(t *testing.T) {
	for _, tc := range []struct {
		input error
		want  error
	}{
		{nil, nil},
		{errcode.WORK002, errcode.WORK002},
		{errors.New("private provider failure"), errcode.PLATFORM001},
	} {
		called := false
		worker := periodicWorker[webhookProcess]{run: func(ctx context.Context) error {
			if ctx != t.Context() {
				t.Fatal("worker did not forward the job context")
			}
			called = true
			return tc.input
		}}
		err := worker.Work(t.Context(), &river.Job[webhookProcess]{})
		if !called || !errors.Is(err, tc.want) {
			t.Fatalf("callback called=%v, error=%v, want %v", called, err, tc.want)
		}
		if err != nil && err.Error() != tc.want.Error() {
			t.Fatalf("worker error = %q, want only the safe code %q", err, tc.want)
		}
	}
}

func TestRunBuildDeadlineFitsWorkerJob(t *testing.T) {
	if work.RunBuildTimeout != 20*time.Minute || work.RunBuildTimeout >= defaultJobTTL || defaultJobTTL != 22*time.Minute {
		t.Fatalf("빌드 단계 기한 %s, River 작업 상한 %s", work.RunBuildTimeout, defaultJobTTL)
	}
}
