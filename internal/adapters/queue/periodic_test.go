package queue

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
)

func TestCancelConsumerWithPeriodicJobsEnabled(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://fixture@127.0.0.1:1/fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	bind := func(func(context.Context, pgx.Tx, ports.DispatchNotice) error) ports.TxBinder {
		return testBinder{tx: &testDispatchTx{}}
	}
	unexpectedPeriodic := func(context.Context) error {
		t.Error("cancelled consumer started a periodic job")
		return nil
	}
	r, err := NewRiver(pool, bind, RiverConfig{
		RetainWebhooks: unexpectedPeriodic, ProcessWebhooks: unexpectedPeriodic,
		PollGitHub: unexpectedPeriodic, CollectRegistryImages: unexpectedPeriodic,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.Consume(ctx, func(context.Context, ports.DispatchNotice) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestPeriodicWorkerPreservesContextAndRedactsErrors(t *testing.T) {
	for _, failure := range []error{nil, errors.New("private registry error")} {
		ctx := t.Context()
		called := false
		worker := periodicWorker[registryCollection]{run: func(got context.Context) error {
			called = true
			if got != ctx {
				t.Error("periodic job lost its context")
			}
			return failure
		}}
		err := worker.Work(ctx, &river.Job[registryCollection]{})
		if !called || (failure == nil && err != nil) ||
			(failure != nil && (!errors.Is(err, errcode.PLATFORM001) || errors.Is(err, failure))) {
			t.Fatalf("periodic callback called=%v, error=%v", called, err)
		}
	}
}
