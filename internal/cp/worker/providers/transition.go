package providers

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// ExposureStore commits the result before a subsequent lease may resume it.
// The transition belongs to the same approved operation and route generation.
type ExposureStore interface {
	UpdateExposure(context.Context, ports.ApprovedStepRef,
		func(providers.ExposureTransition) providers.ExposureTransition) error
}

func ExposureEffect(store ExposureStore, effects providers.TransitionEffects, now func() time.Time) Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if store == nil || now == nil {
			return errcode.REQ006
		}
		var state providers.ExposureTransition
		var effectErr error
		err := store.UpdateExposure(ctx, step, func(current providers.ExposureTransition) providers.ExposureTransition {
			state, effectErr = providers.AdvanceExposure(ctx, current, effects, now())
			return state
		})
		if err != nil {
			return err
		}
		switch state.Phase {
		case providers.ExposureDone:
			return nil
		case providers.ExposureHeld:
			return heldExposure{}
		case providers.ExposureFailed:
			return rejectedExposure{}
		case providers.PrepareExposure, providers.SwitchDNS, providers.VerifyExposure, providers.RestoreDNS, providers.RetireExposure:
			if effectErr == nil {
				return pendingExposure{}
			}
		}
		if effectErr == nil {
			return errcode.WORK001
		}
		return effectErr
	}
}

type heldExposure struct{}

func (heldExposure) Error() string        { return errcode.WORK002.Error() }
func (heldExposure) OutcomeUnknown() bool { return true }

type rejectedExposure struct{}

func (rejectedExposure) Error() string        { return errcode.ROUTE002.Error() }
func (rejectedExposure) EffectRejected() bool { return true }

type pendingExposure struct{}

func (pendingExposure) Error() string             { return "exposure transition pending" }
func (pendingExposure) RetryAfter() time.Duration { return 5 * time.Second }
