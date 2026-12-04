package postgres

import (
	"context"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const providerSendWindow = 10 * time.Second

type providerSendApproval struct {
	pid                                 int32
	backendStart                        time.Time
	deadline                            time.Time
	installation, organization, account work.ID
	sent                                bool
	blocked                             bool
}

func (a *providerSendApproval) bind(ctx context.Context, tx pgx.Tx, installation, organization, account work.ID) error {
	if err := checkProviderNotRevoked(ctx, tx, installation, organization, account); err != nil {
		return err
	}
	a.installation, a.organization, a.account = installation, organization, account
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
				q := sqlgen.New(tx)
				if err := q.BindWorkerScope(bounded, sqlgen.BindWorkerScopeParams{
					OrgID: postgresID(a.organization), InstallationID: postgresID(a.installation),
				}); err != nil {
					return err
				}
				if err := checkProviderNotRevoked(bounded, tx, a.installation, a.organization, a.account); err != nil {
					return err
				}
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

func checkProviderNotRevoked(ctx context.Context, tx pgx.Tx, installation, org, account work.ID) error {
	revoked, err := providerAccountRevoked(ctx, tx, installation, org, account)
	if err != nil || revoked {
		return errors.Join(errcode.SECRET001, err)
	}
	return nil
}

func providerAccountRevoked(ctx context.Context, tx pgx.Tx, installation, org, account work.ID) (bool, error) {
	var revoked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM provider_account_revocations
		WHERE (installation_id,org_id,account_id)=($1,$2,$3))`, postgresID(installation), postgresID(org), postgresID(account)).Scan(&revoked)
	return revoked, err
}

func (store *Store) CheckProviderNotRevoked(ctx context.Context, installation, org, account work.ID) error {
	if store.role != Worker || installation != store.installation {
		return errcode.SECRET001
	}
	return store.inWorkerTx(ctx, org, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		return checkProviderNotRevoked(ctx, tx, installation, org, account)
	})
}
