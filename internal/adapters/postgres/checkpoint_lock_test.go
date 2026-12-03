package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

func TestCheckpointLocksRejectInvalidScopeAndReleaseLostSession(t *testing.T) {
	ctx, store := openFixture(t, Recovery)
	_, api := openFixture(t, API)
	installation := work.ID{8}
	reject := func(context.Context) error {
		t.Error("a rejected checkpoint lock ran the callback")
		return nil
	}
	checkDenied := func(err error) {
		t.Helper()
		if !errors.Is(err, recovery.ErrCheckpoint) {
			t.Fatalf("checkpoint lock error = %v, want checkpoint denial", err)
		}
	}
	checkDenied(api.WithCheckpointDestination(ctx, installation, reject))
	acquired, err := api.WithCheckpointReplication(ctx, installation, reject)
	checkDenied(err)
	if acquired {
		t.Fatal("API acquired the checkpoint replication lock")
	}
	checkDenied(store.WithCheckpointDestination(ctx, work.ID{}, reject))
	checkDenied(store.WithCheckpointDestination(ctx, installation, nil))
	disconnected := errors.New("checkpoint session disconnected")
	err = store.WithCheckpointDestination(ctx, installation, func(locked context.Context) error {
		_, err := store.WithCheckpointReplication(locked, work.ID{9}, reject)
		checkDenied(err)
		session, ok := locked.Value(checkpointLockContextKey{}).(checkpointSession)
		if !ok {
			t.Fatal("destination lock did not bind its connection")
		}
		requireOK(t, session.conn.Close(locked))
		err = session.transaction(locked, pgx.TxOptions{}, func(pgx.Tx) error {
			t.Error("a transaction ran on the disconnected session")
			return nil
		})
		if err == nil {
			t.Fatal("a transaction began on the disconnected session")
		}
		return disconnected
	})
	if !errors.Is(err, recovery.ErrCheckpoint) || !errors.Is(err, disconnected) {
		t.Fatalf("lost-lock error dropped the callback result or lock failure: %v", err)
	}
	requireOK(t, store.WithCheckpointDestination(ctx, installation, func(context.Context) error {
		return nil
	}))
}
