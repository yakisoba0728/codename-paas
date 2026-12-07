package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

// transitionObservationWait keeps the wait and one more review inside the
// 15-second management request limit (N9 R-1).
const (
	transitionObservationWait  = 10 * time.Second
	transitionObservationRetry = 250 * time.Millisecond
)

// awaitTransitionObservation repeats a transition review while the signer
// reports only that the worker has not stored the report at its floor. Each
// call is its own signer request and transaction; no caller lock is held.
func awaitTransitionObservation(ctx context.Context, wait time.Duration, review func(context.Context) error) error {
	deadline := time.Now().Add(wait)
	for {
		err := review(ctx)
		if !errors.Is(err, ports.ErrTransitionObservationPending) || !time.Now().Add(transitionObservationRetry).Before(deadline) {
			return err
		}
		timer := time.NewTimer(transitionObservationRetry)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}
