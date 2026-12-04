//go:build integration

package testkit

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	runPrefix   = "cn-r0b2-"
	runLabel    = "codename.example/test-run"
	gateLabel   = "codename.example/ir0-gate"
	liveTimeout = 3 * time.Minute
)

// TerminationSignal requests graceful shutdown of a fixture process.
const TerminationSignal = syscall.SIGTERM

const (
	PauseSignal  = syscall.SIGSTOP
	ResumeSignal = syscall.SIGCONT
)

func AddressInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

type liveRun struct {
	name string
	ctx  context.Context
	t    testing.TB
}

func newLiveRun(t testing.TB, toggle string) liveRun {
	t.Helper()
	timeout := liveTimeout
	if extended, ok := liveTimeouts.Load(t); ok {
		timeout = extended.(time.Duration)
	}
	return newLiveRunWithTimeout(t, toggle, timeout)
}

var liveTimeouts sync.Map

// WithLiveTimeout gives the live fixtures that t starts from now on an observation window of timeout instead of the
// default, for tests that observe one fixture across many cases.
func WithLiveTimeout(t testing.TB, timeout time.Duration) {
	t.Helper()
	if timeout <= liveTimeout {
		t.Fatalf("live timeout %s does not extend the default %s", timeout, liveTimeout)
	}
	liveTimeouts.Store(t, timeout)
	t.Cleanup(func() { liveTimeouts.Delete(t) })
}

func newLiveRunWithTimeout(t testing.TB, toggle string, timeout time.Duration) liveRun {
	t.Helper()
	if os.Getenv(toggle) != "1" {
		t.Skipf("%s=1", toggle)
	}
	signalCtx, release := signal.NotifyContext(t.Context(), os.Interrupt, TerminationSignal)
	t.Cleanup(release)
	ctx, cancel := context.WithTimeout(signalCtx, timeout)
	t.Cleanup(cancel)
	return liveRun{name: runPrefix + strings.ToLower(rand.Text()), ctx: ctx, t: t}
}

func (run liveRun) labels() map[string]string {
	labels := map[string]string{runLabel: run.name}
	if gate := os.Getenv("CODENAME_IR0_GATE_ID"); gate != "" {
		labels[gateLabel] = gate
	}
	return labels
}

func (run liveRun) cleanup(remove func(context.Context) error) {
	run.t.Helper()
	run.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(run.ctx), 90*time.Second)
		defer cancel()
		if err := remove(ctx); err != nil {
			run.t.Errorf("%s cleanup: %v", run.name, err)
		}
	})
}

func waitReady(ctx context.Context, check func(context.Context) error) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := check(probe)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
