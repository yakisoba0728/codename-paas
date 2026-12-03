// Package providers runs resolved provider effects on the worker's durable queue.
package providers

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Effect func(context.Context, ports.ApprovedStepRef) error

type Dispatch struct {
	Holder    ports.ID
	Leases    ports.StepLeases
	Acquire   func(context.Context, ports.StepKey) (ports.LeaseFence, error)
	HoldRetry func(context.Context, ports.LeaseFence, ports.ProviderMaterialRetry) error
	Complete  func(context.Context, ports.LeaseFence, ports.StepReceipt) error
	// Resolve loads the immutable approved input and binds it to the current account scope.
	// A nil effect delegates unrelated operations to Next.
	Resolve func(context.Context, ports.DispatchNotice) (Effect, error)
	Next    ports.DispatchHandler
}

func (d Dispatch) Handle(ctx context.Context, notice ports.DispatchNotice) error {
	if d.Holder == (ports.ID{}) || d.Leases == nil || d.Resolve == nil {
		return errcode.PROVIDER001
	}
	effect, err := d.Resolve(ctx, notice)
	if err != nil {
		return err
	}
	if effect == nil {
		if d.Next == nil {
			return errcode.WORK001
		}
		return d.Next(ctx, notice)
	}
	key := ports.StepKey{
		OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, HolderID: d.Holder, TrustGeneration: notice.TrustGeneration,
	}
	acquire := d.Acquire
	if acquire == nil {
		acquire = d.Leases.Acquire
	}
	lease, err := acquire(ctx, key)
	if err != nil {
		return err
	}
	return d.apply(ctx, effect, lease)
}

func (d Dispatch) apply(ctx context.Context, effect Effect, lease ports.LeaseFence) error {
	bounded, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	defer cancel()
	outcome := runtime.OutcomeObserved
	if err := effect(bounded, ports.ApprovedStepRef{Key: lease.Key, Fence: lease}); err != nil {
		var retry ports.ProviderMaterialRetry
		if d.HoldRetry != nil && errors.As(err, &retry) {
			if err := d.HoldRetry(ctx, lease, retry); err != nil {
				return err
			}
			return retry
		}
		var uncertain interface{ OutcomeUnknown() bool }
		var rejected interface{ EffectRejected() bool }
		switch {
		case errors.As(err, &uncertain) && uncertain.OutcomeUnknown():
			outcome = runtime.OutcomeUnknown
		case errors.As(err, &rejected) && rejected.EffectRejected():
			outcome = runtime.OutcomeRejected
		default:
			return err
		}
	}
	complete := d.Complete
	if complete == nil {
		complete = d.Leases.Complete
	}
	return complete(ctx, lease, ports.StepReceipt{
		WorkDigest: lease.WorkDigest, Result: runtime.Receipt{Outcome: outcome},
	})
}
