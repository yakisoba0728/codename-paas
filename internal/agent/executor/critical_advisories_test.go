package executor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

// reseal keeps the work digest valid so that the binding check under test is the one that denies the work.
func reseal(t *testing.T, w *workcodec.SignedEnvelope) {
	t.Helper()
	digest, err := workcodec.WorkDigest(w)
	if err != nil {
		t.Fatal(err)
	}
	w.WorkDigest = digest[:]
}

func TestCriticalAdvisoryStaleWork(t *testing.T) {
	const other = "00000000-0000-4000-8000-000000000002"
	for _, tc := range []struct {
		id    string
		stale func(*testing.T, *workcodec.HelloResult, *workcodec.SignedEnvelope)
	}{
		{"GHSA-jj6h-388v-9rwm", func(t *testing.T, _ *workcodec.HelloResult, w *workcodec.SignedEnvelope) {
			w.TargetId = other
			reseal(t, w)
		}},
		{"GHSA-87rx-r765-9c93", func(_ *testing.T, cp *workcodec.HelloResult, _ *workcodec.SignedEnvelope) { cp.PolicyGeneration++ }},
		{"GHSA-9f4v-6m79-92m8", func(t *testing.T, _ *workcodec.HelloResult, w *workcodec.SignedEnvelope) {
			w.ResourceGeneration = 0
			reseal(t, w)
		}},
		{"GHSA-2jv8-39rp-cqqr", func(t *testing.T, _ *workcodec.HelloResult, w *workcodec.SignedEnvelope) {
			w.AgentId = other
			reseal(t, w)
		}},
	} {
		t.Run("CT-GEN-01/"+tc.id, func(t *testing.T) {
			run := func(stale bool) (int, *testRuntime, *testJournal, error) {
				h, cp, w := fixtureEnvelope(t)
				if stale {
					tc.stale(t, cp, w)
				}
				binds := 0
				j := &testJournal{fresh: true, receipt: &workcodec.Receipt{ReceiptPhase: workcodec.Accepted}}
				r := &testRuntime{outcome: runtime.OutcomeObserved}
				e := Executor{Journal: j, Runtime: r, Bind: func(context.Context, *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
					binds++
					return runtime.VerifiedEnvelope{}, nil
				}}
				err := e.Run(t.Context(), w, h, cp, "key", func(context.Context) (time.Time, error) { return time.Now().Add(time.Minute), nil },
					func(*workcodec.Receipt) error { return nil })
				return binds, r, j, err
			}
			if binds, r, j, err := run(false); err != nil || binds != 1 || r.calls != 1 || j.accepted != 1 || j.finished == nil ||
				j.finished.ReceiptPhase != workcodec.Completed {
				t.Fatalf("current work: %v, binds %d, runtime calls %d, journal accepts %d", err, binds, r.calls, j.accepted)
			}
			binds, r, j, err := run(true)
			if !errors.Is(err, workcodec.ErrWorkDenied) || binds != 0 || r.calls != 0 || j.accepted != 0 || j.finished != nil {
				t.Fatalf("stale work: %v, binds %d, runtime calls %d, journal accepts %d, finish %v", err, binds, r.calls, j.accepted, j.finished)
			}
			t.Logf("work with a valid digest denied with %q; bind, journal accept, journal finish and runtime calls 0", err)
		})
	}
}
