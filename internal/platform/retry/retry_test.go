package retry

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/platform/clock"
)

func TestWait_Budgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := Policy{Attempts: 3, Initial: time.Second, Maximum: 1500 * time.Millisecond, Budget: 4 * time.Second}
		source := clock.Real{}
		if limits.ceiling(2) != limits.Maximum {
			t.Fatal("retry delay did not reach its cap")
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		deadline, end := context.WithTimeout(t.Context(), 2*time.Second)
		defer end()
		for _, tc := range []struct {
			name    string
			policy  Policy
			ctx     context.Context
			attempt int
			delay   time.Duration
			want    error
		}{
			{"bad policy", Policy{}, t.Context(), 1, 0, ErrPolicy},
			{"bad attempt", limits, t.Context(), 0, 0, ErrPolicy},
			{"canceled", limits, canceled, 1, 0, context.Canceled},
			{"exhausted", limits, t.Context(), 3, 0, ErrBudget},
			{"retry-after outside budget", limits, t.Context(), 1, 4 * time.Second, ErrBudget},
			{"retry-after outside deadline", limits, deadline, 1, 2 * time.Second, ErrBudget},
			{"retry-after observed", limits, t.Context(), 1, 2 * time.Second, nil},
		} {
			started := source.Now()
			got := tc.policy.Wait(tc.ctx, source, started, tc.attempt, tc.delay)
			if !errors.Is(got, tc.want) {
				t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			}
			if tc.want == nil && source.Now().Sub(started) != tc.delay {
				t.Errorf("%s: retry-after was not honored", tc.name)
			}
		}
	})
}

func TestWait_CancelDuringDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		source := clock.Real{}
		policy := Policy{Attempts: 3, Initial: time.Second, Maximum: 5 * time.Second, Budget: time.Minute}
		if err := policy.Wait(ctx, source, source.Now(), 1, time.Minute/2); !errors.Is(err, context.Canceled) {
			t.Fatalf("wait: %v", err)
		}
	})
}
