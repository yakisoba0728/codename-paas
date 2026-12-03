package worker

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type DispatchSource interface {
	NextDispatchBatch(context.Context, time.Duration) (ports.ID, []ports.DispatchRef, error)
	HoldUnacknowledged(context.Context, ports.ID) error
	PruneReceiptInbox(context.Context, ports.ID) (int64, error)
}

type Worker struct {
	Dispatcher      ports.Dispatcher
	Outbox          DispatchSource
	Handle          ports.DispatchHandler
	ProcessReceipts func(context.Context, ports.ID) error
	Interval        time.Duration
}

func (w Worker) Run(ctx context.Context) error {
	if w.Dispatcher == nil || w.Outbox == nil || w.Handle == nil || w.Interval <= 0 {
		return errcode.REQ006
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	consumer := make(chan error, 1)
	go func() { consumer <- w.Dispatcher.Consume(run, w.Handle) }()
	publishErr, stopped := w.publish(run, consumer)
	cancel()
	if stopped {
		return publishErr
	}
	if errors.Is(publishErr, ctx.Err()) {
		publishErr = nil
	}
	return errors.Join(publishErr, <-consumer)
}

func (w Worker) publish(ctx context.Context, consumer <-chan error) (error, bool) {
	ticker := time.NewTicker(w.Interval)
	defer ticker.Stop()
	for {
		found, err := w.scan(ctx)
		if err != nil {
			return err, false
		}
		if found {
			select {
			case err := <-consumer:
				return err, true
			case <-ctx.Done():
				return nil, false
			default:
			}
			continue
		}
		select {
		case err := <-consumer:
			return err, true
		case <-ctx.Done():
			return nil, false
		case <-ticker.C:
		}
	}
}

func (w Worker) scan(ctx context.Context) (bool, error) {
	org, batch, err := w.Outbox.NextDispatchBatch(ctx, w.Interval)
	if err != nil {
		return false, err
	}
	if org == (ports.ID{}) {
		return false, nil
	}
	// Validate frames already in the inbox before checking the receipt deadline.
	if w.ProcessReceipts != nil {
		if err := w.ProcessReceipts(ctx, org); err != nil {
			return false, err
		}
	}
	if err := w.Outbox.HoldUnacknowledged(ctx, org); err != nil {
		return false, err
	}
	for _, ref := range batch {
		if err := w.Dispatcher.Dispatch(ctx, ref); err != nil {
			return false, err
		}
	}
	_, err = w.Outbox.PruneReceiptInbox(ctx, org)
	return true, err
}
