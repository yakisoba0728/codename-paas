package operations

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// ExecuteStep reconciles previous effects before starting work on a reacquired lease.
// It stops side effects on context cancellation and returns a durable outcome.
type ExecuteStep func(context.Context, ports.LeaseFence) (ports.StepReceipt, error)

type StepHandler struct {
	Leases     ports.StepLeases
	HolderID   ports.ID
	RenewEvery time.Duration
	Execute    ExecuteStep
}

func (h StepHandler) Handle(ctx context.Context, notice ports.DispatchNotice) error {
	if h.Leases == nil || h.Execute == nil || h.HolderID == (ports.ID{}) || h.RenewEvery <= 0 {
		return errcode.REQ006
	}
	fence, err := h.Leases.Acquire(ctx, ports.StepKey{
		OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: notice.Step,
		HolderID: h.HolderID, TrustGeneration: notice.TrustGeneration,
	})
	if err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	heartbeats := make(chan leaseUpdate, 1)
	go h.renewUntilStopped(ctx, run, cancel, fence, heartbeats)
	receipt, err := h.Execute(run, fence)
	cancel()
	latest := <-heartbeats
	if latest.err != nil {
		if errors.Is(latest.err, errcode.WORK003) && err == nil && receipt.WorkDigest == latest.fence.WorkDigest {
			return h.Leases.Complete(ctx, latest.fence, receipt)
		}
		return latest.err
	}
	if err != nil {
		return err
	}
	return h.Leases.Complete(ctx, latest.fence, receipt)
}

type leaseUpdate struct {
	fence ports.LeaseFence
	err   error
}

func (h StepHandler) renewUntilStopped(ctx, run context.Context, cancel context.CancelFunc, fence ports.LeaseFence, result chan<- leaseUpdate) {
	defer cancel()
	ticker := time.NewTicker(h.RenewEvery)
	defer ticker.Stop()
	for {
		select {
		case <-run.Done():
			result <- leaseUpdate{fence: fence}
			return
		case <-ticker.C:
			budget, stop := context.WithTimeout(ctx, h.RenewEvery)
			next, err := h.Leases.Renew(budget, fence)
			stop()
			if err != nil {
				if errors.Is(err, context.Canceled) && ctx.Err() != nil {
					err = ctx.Err()
				}
				result <- leaseUpdate{fence: fence, err: err}
				return
			}
			fence = next
		}
	}
}
