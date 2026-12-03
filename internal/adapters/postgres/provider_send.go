package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const providerSendWindow = 10 * time.Second

type providerSendApproval struct {
	pid          int32
	backendStart time.Time
	deadline     time.Time
	sent         bool
	blocked      bool
}

func (a *providerSendApproval) bind(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE NONE"); err != nil {
		return databaseError("could not inspect provider approval connection", err)
	}
	err := tx.QueryRow(ctx, "SELECT pid, backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()").
		Scan(&a.pid, &a.backendStart)
	// Start the budget before COMMIT so delay resuming after the commit cannot extend it.
	a.deadline = time.Now().Add(providerSendWindow)
	return databaseError("could not identify provider approval session", err)
}

func (a *providerSendApproval) committed(store *Store) ports.ProviderSendCheck {
	return func(ctx context.Context) (time.Time, error) {
		if !a.blocked && time.Now().Before(a.deadline) {
			bounded, cancel := context.WithDeadline(ctx, a.deadline)
			defer cancel()
			var connected bool
			// The login role can inspect its backends even when the worker role cannot.
			err := store.inTx(bounded, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
				if _, err := tx.Exec(bounded, "SET LOCAL ROLE NONE"); err != nil {
					return err
				}
				return tx.QueryRow(bounded, `SELECT EXISTS (
					SELECT FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND usename=session_user)`,
					a.pid, a.backendStart).Scan(&connected)
			})
			if err == nil && connected && bounded.Err() == nil && time.Now().Before(a.deadline) {
				a.sent = true
				return a.deadline, nil
			}
		}
		a.blocked = true
		return time.Time{}, ports.ProviderSendBlocked{PreviouslySent: a.sent}
	}
}
