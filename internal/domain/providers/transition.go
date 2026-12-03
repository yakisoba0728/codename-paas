package providers

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Exposure string

const (
	Edge   Exposure = "edge"
	Tunnel Exposure = "tunnel"
)

type TransitionPhase string

const (
	PrepareExposure TransitionPhase = "prepare"
	SwitchDNS       TransitionPhase = "switch-dns"
	VerifyExposure  TransitionPhase = "verify"
	RestoreDNS      TransitionPhase = "restore-dns"
	RetireExposure  TransitionPhase = "retire"
	ExposureDone    TransitionPhase = "done"
	ExposureFailed  TransitionPhase = "failed"
	ExposureHeld    TransitionPhase = "held"
)

const DNSVerificationLimit = 10 * time.Minute

type ExposureTransition struct {
	Runtime       work.RuntimeKind
	From, To      Exposure
	Managed       bool
	DNSAccount    ports.ProviderAccountRef
	TunnelAccount ports.ProviderAccountRef
	PreviousTTL   time.Duration
	Phase         TransitionPhase
	VerifyBy      time.Time
	RetireAt      time.Time
}

type TransitionEffects struct {
	// PrepareEdge obtains an HTTP-01 certificate through the still-active tunnel
	// and probes the edge with the approved Host and SNI. PrepareTunnel verifies
	// the new ingress, live connector and a connector-network Host probe.
	PrepareEdge, PrepareTunnel func(context.Context) error
	SwapDNS                    func(context.Context, bool) error
	Verify                     func(context.Context, Exposure) error
	Discard                    func(context.Context, Exposure) error
	// Finalize commits the new exposure and clears the pending change.
	Finalize func(context.Context, Exposure) error
}

// AdvanceExposure takes one step of a persisted transition. Each effect is
// idempotent for the approved transition because the worker can lose its lease
// after an effect and before recording this result.
func AdvanceExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, now time.Time) (ExposureTransition, error) {
	if !state.valid() || effects.Verify == nil || effects.Finalize == nil || effects.Discard == nil || now.IsZero() {
		return state, errcode.REQ006
	}
	switch state.Phase {
	case PrepareExposure:
		return prepareExposure(ctx, state, effects, now)
	case SwitchDNS:
		return switchExposure(ctx, state, effects, now)
	case VerifyExposure:
		return verifyExposure(ctx, state, effects, now)
	case RestoreDNS:
		return restoreExposure(ctx, state, effects)
	case RetireExposure:
		return retireExposure(ctx, state, effects, now)
	case ExposureDone, ExposureFailed, ExposureHeld:
		return state, nil
	default:
		return state, errcode.REQ006
	}
}

func (s ExposureTransition) valid() bool {
	direction := (s.From == Edge && s.To == Tunnel) || (s.From == Tunnel && s.To == Edge)
	return direction && s.Runtime == work.RuntimeDocker && s.PreviousTTL > 0 &&
		(!s.Managed || (s.DNSAccount != (ports.ProviderAccountRef{}) && s.DNSAccount == s.TunnelAccount))
}

func prepareExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, now time.Time) (ExposureTransition, error) {
	prepare := effects.PrepareEdge
	if state.To == Tunnel {
		prepare = effects.PrepareTunnel
	}
	if prepare == nil {
		return state, errcode.REQ006
	}
	if err := prepare(ctx); err != nil {
		return discardExposure(ctx, state, effects, errcode.New(errcode.ROUTE002, err))
	}
	state.Phase = SwitchDNS
	if state.Managed {
		state.VerifyBy = now.Add(DNSVerificationLimit)
	}
	return state, nil
}

func switchExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, now time.Time) (ExposureTransition, error) {
	if state.Managed {
		if !now.Before(state.VerifyBy) {
			state.Phase = RestoreDNS
			return state, nil
		}
		if effects.SwapDNS == nil {
			return state, errcode.REQ006
		}
		if err := effects.SwapDNS(ctx, false); err != nil {
			if outcomeUnknown(err) {
				state.Phase = ExposureHeld
				return state, err
			}
			return discardExposure(ctx, state, effects, err)
		}
	}
	state.Phase = VerifyExposure
	return state, nil
}

func verifyExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, now time.Time) (ExposureTransition, error) {
	if state.Managed && !now.Before(state.VerifyBy) {
		state.Phase = RestoreDNS
		return state, nil
	}
	budget := 15 * time.Second
	if state.Managed {
		budget = min(budget, state.VerifyBy.Sub(now))
	}
	probe, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if err := effects.Verify(probe, state.To); err != nil {
		return state, nil
	}
	state.Phase, state.RetireAt = RetireExposure, now.Add(state.PreviousTTL)
	return state, nil
}

func restoreExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects) (ExposureTransition, error) {
	if effects.SwapDNS == nil {
		return state, errcode.REQ006
	}
	if err := effects.SwapDNS(ctx, true); err != nil {
		state.Phase = ExposureHeld
		return state, err
	}
	verify, cancel := context.WithTimeout(ctx, DNSVerificationLimit)
	defer cancel()
	if err := effects.Verify(verify, state.From); err != nil {
		state.Phase = ExposureHeld
		return state, err
	}
	return discardExposure(ctx, state, effects, errcode.ROUTE002)
}

func retireExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, now time.Time) (ExposureTransition, error) {
	if state.RetireAt.IsZero() {
		return state, errcode.REQ006
	}
	if now.Before(state.RetireAt) {
		return state, nil
	}
	if err := effects.Discard(ctx, state.From); err != nil {
		if outcomeUnknown(err) {
			state.Phase = ExposureHeld
		}
		return state, err
	}
	if err := effects.Finalize(ctx, state.To); err != nil {
		return state, err
	}
	state.Phase = ExposureDone
	return state, nil
}

func discardExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, cause error) (ExposureTransition, error) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if err := effects.Discard(cleanup, state.To); err != nil {
		state.Phase = ExposureHeld
		return state, errors.Join(cause, err)
	}
	state.Phase = ExposureFailed
	return state, cause
}

func CancelManualExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects) (ExposureTransition, error) {
	if !state.valid() || state.Managed || state.Phase != VerifyExposure || effects.Discard == nil {
		return state, errcode.REQ006
	}
	return discardExposure(ctx, state, effects, nil)
}
