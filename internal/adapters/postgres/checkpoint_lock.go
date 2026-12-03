package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	checkpointDestinationLock = "codename.checkpoint-destination:"
	checkpointReplicationLock = "codename.checkpoint-replication:"
)

type checkpointLockContextKey struct{}

type checkpointSession struct {
	store                            *Store
	installation                     work.ID
	conn                             *pgx.Conn
	destinationHeld, replicationHeld bool
}

func (store *Store) WithCheckpointDestination(ctx context.Context, installation work.ID, run func(context.Context) error) error {
	if store.role != Recovery {
		return recovery.ErrCheckpoint
	}
	acquired, err := store.withCheckpointLock(ctx, installation, checkpointDestinationLock, run)
	if err == nil && !acquired {
		return recovery.ErrCheckpoint
	}
	return err
}

func (store *Store) WithCheckpointReplication(ctx context.Context, installation work.ID, run func(context.Context) error) (bool, error) {
	if store.role != Worker && store.role != Recovery {
		return false, recovery.ErrCheckpoint
	}
	return store.withCheckpointLock(ctx, installation, checkpointReplicationLock, run)
}

func (store *Store) withCheckpointLock(ctx context.Context, installation work.ID, prefix string, run func(context.Context) error) (bool, error) {
	if installation == (work.ID{}) || run == nil || (store.installation != (work.ID{}) && store.installation != installation) {
		return false, recovery.ErrCheckpoint
	}
	key := prefix + installation.String()
	if active, ok := ctx.Value(checkpointLockContextKey{}).(checkpointSession); ok {
		if active.store != store || active.installation != installation || !active.destinationHeld || active.replicationHeld || prefix != checkpointReplicationLock {
			return false, recovery.ErrCheckpoint
		}
		return active.withLock(ctx, key, prefix, run)
	}
	conn, err := store.pool.Acquire(ctx)
	if err != nil {
		return false, databaseError("could not acquire checkpoint connection", err)
	}
	defer conn.Release()
	active := checkpointSession{store: store, installation: installation, conn: conn.Conn()}
	return active.withLock(ctx, key, prefix, run)
}

func (session checkpointSession) withLock(ctx context.Context, key, prefix string, run func(context.Context) error) (bool, error) {
	var acquired bool
	err := session.conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1,0))`, key).Scan(&acquired)
	if err != nil {
		// Acquisition might have succeeded before cancellation. Closing also releases any outer lock.
		session.close(ctx)
		return false, databaseError("could not acquire checkpoint lock", err)
	}
	if !acquired {
		return false, nil
	}
	switch prefix {
	case checkpointDestinationLock:
		session.destinationHeld = true
	case checkpointReplicationLock:
		session.replicationHeld = true
	}
	result := run(context.WithValue(ctx, checkpointLockContextKey{}, session))
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	var released bool
	err = session.conn.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, key).Scan(&released)
	if err != nil || !released {
		session.close(cleanup)
		return true, errors.Join(result, recovery.ErrCheckpoint)
	}
	return true, result
}

func (session checkpointSession) close(ctx context.Context) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = session.conn.Close(cleanup)
}

func (session checkpointSession) transaction(ctx context.Context, options pgx.TxOptions, run func(pgx.Tx) error) (result error) {
	tx, err := session.conn.BeginTx(ctx, options)
	if err != nil {
		session.close(ctx)
		return databaseError("could not begin checkpoint transaction", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			session.close(cleanup)
			result = errors.Join(result, databaseError("could not roll back checkpoint transaction", err))
		}
	}()
	if err := run(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		var db *pgconn.PgError
		if !errors.As(err, &db) {
			session.close(ctx)
		}
		return databaseError("could not confirm checkpoint commit", err)
	}
	return nil
}
