package providers

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type unknownTransition struct{}

func (unknownTransition) Error() string        { return "ambiguous DNS write" }
func (unknownTransition) OutcomeUnknown() bool { return true }

func TestExposureTransition(t *testing.T) {
	now := time.Now()
	account := ports.ProviderAccountRef{1}
	base := ExposureTransition{Runtime: work.RuntimeDocker, From: Edge, To: Tunnel, Managed: true,
		DNSAccount: account, TunnelAccount: account, PreviousTTL: 5 * time.Minute, Phase: PrepareExposure}
	rejected := errors.New("provider rejected write")
	for _, tc := range []struct {
		name                           string
		prepare, swap, verify, restore error
		want                           []string
		end                            TransitionPhase
	}{
		{"success", nil, nil, nil, nil, []string{"prepare", "swap", "verify", "discard-edge", "finalize"}, ExposureDone},
		{"prepare failure", rejected, nil, nil, nil, []string{"prepare", "discard-tunnel"}, ExposureFailed},
		{"swap rejected", nil, rejected, nil, nil, []string{"prepare", "swap", "discard-tunnel"}, ExposureFailed},
		{"swap unknown", nil, unknownTransition{}, nil, nil, []string{"prepare", "swap"}, ExposureHeld},
		{"verify failure", nil, nil, rejected, nil, []string{"prepare", "swap", "verify", "restore", "verify-previous", "discard-tunnel"}, ExposureFailed},
		{"restore failure", nil, nil, rejected, rejected, []string{"prepare", "swap", "verify", "restore"}, ExposureHeld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			record := func(name string, err error) error {
				calls = append(calls, name)
				return err
			}
			effects := TransitionEffects{
				PrepareTunnel: func(context.Context) error { return record("prepare", tc.prepare) },
				SwapDNS: func(_ context.Context, undo bool) error {
					if undo {
						return record("restore", tc.restore)
					}
					return record("swap", tc.swap)
				},
				Verify: func(_ context.Context, path Exposure) error {
					if path == Edge {
						return record("verify-previous", nil)
					}
					return record("verify", tc.verify)
				},
				Discard:  func(_ context.Context, path Exposure) error { return record("discard-"+string(path), nil) },
				Finalize: func(context.Context, Exposure) error { return record("finalize", nil) },
			}
			state := advanceTestExposure(t.Context(), base, effects, now, tc.verify != nil)
			if state.Phase != tc.end || !slices.Equal(calls, tc.want) {
				t.Fatalf("phase=%s calls=%v want %s/%v", state.Phase, calls, tc.end, tc.want)
			}
		})
	}
}

func advanceTestExposure(ctx context.Context, state ExposureTransition, effects TransitionEffects, now time.Time, failProbe bool) ExposureTransition {
	for _, at := range []time.Time{now, now, now} {
		state, _ = AdvanceExposure(ctx, state, effects, at)
	}
	finish := now.Add(DNSVerificationLimit)
	if !failProbe {
		state, _ = AdvanceExposure(ctx, state, effects, now.Add(time.Minute))
	}
	for range 3 {
		state, _ = AdvanceExposure(ctx, state, effects, finish)
	}
	return state
}

func TestManualExposureWaitsForOperator(t *testing.T) {
	now := time.Now()
	state := ExposureTransition{Runtime: work.RuntimeDocker, From: Tunnel, To: Edge, PreviousTTL: time.Minute, Phase: PrepareExposure}
	var prepared, discarded bool
	effects := TransitionEffects{
		PrepareEdge: func(context.Context) error { prepared = true; return nil },
		Verify:      func(context.Context, Exposure) error { return errcode.ROUTE002 },
		Discard:     func(_ context.Context, path Exposure) error { discarded = path == Edge; return nil },
		Finalize:    func(context.Context, Exposure) error { return errcode.ROUTE002 },
	}
	for range 3 {
		var err error
		state, err = AdvanceExposure(t.Context(), state, effects, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !prepared || state.Phase != VerifyExposure || discarded {
		t.Fatalf("manual state = %s", state.Phase)
	}
	state, err := CancelManualExposure(t.Context(), state, effects)
	if err != nil || state.Phase != ExposureFailed || !discarded {
		t.Fatalf("manual cancellation: %s %v", state.Phase, err)
	}
}
