package queue

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

// Publish moves one locked notice to the delivery queue and commits both writes.
func Publish(ctx context.Context, binder ports.TxBinder, ref ports.DispatchRef) error {
	return binder.WithDispatchTx(ctx, ref, func(ctx context.Context, tx ports.DispatchTx) error {
		notice, err := tx.LockPending(ctx)
		if err != nil || notice == (ports.DispatchNotice{}) {
			return err
		}
		if err := tx.Enqueue(ctx, notice); err != nil {
			return err
		}
		return tx.MarkPublished(ctx)
	})
}
