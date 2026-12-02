package retry

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"time"

	"github.com/codename-dev/codename/internal/platform/clock"
)

var ErrPolicy = errors.New("invalid retry policy")
var ErrBudget = errors.New("retry budget exhausted")

// Policy bounds retries of a caller-approved repeatable operation.
type Policy struct {
	Attempts int
	Initial  time.Duration
	Maximum  time.Duration
	Budget   time.Duration
}

// Wait applies full jitter with a cap. The caller retains control of retry safety.
func (policy Policy) Wait(ctx context.Context, source clock.Clock, started time.Time, attempt int, retryAfter time.Duration) error {
	if policy.Attempts < 1 || policy.Initial <= 0 || policy.Maximum < policy.Initial ||
		policy.Budget <= 0 || attempt < 1 || retryAfter < 0 || source == nil {
		return ErrPolicy
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if attempt >= policy.Attempts {
		return ErrBudget
	}
	delay := max(jitter(policy.ceiling(attempt)), retryAfter)
	now := source.Now()
	remaining := policy.Budget - max(now.Sub(started), 0)
	if deadline, ok := ctx.Deadline(); ok {
		remaining = min(remaining, deadline.Sub(now))
	}
	if delay >= remaining {
		return ErrBudget
	}
	timer := source.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C():
		return ctx.Err()
	}
}

func (policy Policy) ceiling(attempt int) time.Duration {
	delay := policy.Initial
	for i := 1; i < attempt && delay < policy.Maximum; i++ {
		if delay > policy.Maximum/2 {
			return policy.Maximum
		}
		delay *= 2
	}
	return delay
}

func jitter(ceiling time.Duration) time.Duration {
	value, err := rand.Int(rand.Reader, big.NewInt(int64(ceiling)))
	if err != nil {
		return ceiling
	}
	return time.Duration(value.Int64())
}
