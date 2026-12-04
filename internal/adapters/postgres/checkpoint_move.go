package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrCheckpointMovedHead = errors.New("checkpoint head changed during destination transfer")

func (store *Store) CheckpointMoveBase(ctx context.Context, installation work.ID, key ed25519.PublicKey) (recovery.Head, work.Generation, error) {
	var base recovery.Head
	var generation work.Generation
	err := store.checkpointTx(ctx, installation, pgx.ReadOnly, func(tx pgx.Tx) error {
		var err error
		base, err = loadCheckpointHead(ctx, tx, installation)
		if err != nil {
			return err
		}
		if _, err := trustedRecoveryKey(ctx, tx, installation, key, time.Now().UTC()); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT trust_generation FROM installations WHERE id=$1`, postgresID(installation)).Scan(&generation)
		return databaseError("could not read checkpoint installation generation", err)
	})
	return base, generation, err
}

func (store *Store) CommitCheckpointMove(ctx context.Context, installation work.ID, location recovery.CheckpointLocation,
	previous uint64, base recovery.Head, entry recovery.Checkpoint, key ed25519.PublicKey, fingerprint string, forced bool,
) error {
	session, locked := ctx.Value(checkpointLockContextKey{}).(checkpointSession)
	if !locked || session.store != store || !session.destinationHeld || !session.replicationHeld || store.role != Recovery || location.CredentialGeneration != previous+1 ||
		entry.Installation != installation || entry.Kind != recovery.DestinationMoved || len(fingerprint) != 16 ||
		recovery.VerifyChain(installation, base, entry.Head, []recovery.Checkpoint{entry}, key) != nil {
		return recovery.ErrCheckpoint
	}
	endpoint, _, err := ports.BackupStorageScope(location.Endpoint, location.Bucket, "")
	if err != nil {
		return recovery.ErrCheckpoint
	}
	destination := recovery.DestinationID(endpoint, location.Bucket)
	subject, err := (recovery.SubjectKey{Kind: recovery.SubjectDestination, ID: installation, Destination: destination}).Ref()
	if err != nil || entry.Subject != subject {
		return recovery.ErrCheckpoint
	}
	err = store.checkpointTx(ctx, installation, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockInstallationTrust(ctx, tx, installation); err != nil {
			return err
		}
		if err := lockCheckpointAppend(ctx, tx, installation); err != nil {
			return err
		}
		current, err := loadCheckpointHead(ctx, tx, installation)
		if err != nil {
			return err
		}
		if current != base {
			return ErrCheckpointMovedHead
		}
		recoveryTx := recoveryTx{tx: tx, current: recovery.State{Installation: installation, Checkpoint: base}}
		if err := recoveryTx.AppendCheckpointSuffix(ctx, []recovery.Checkpoint{entry}, key); err != nil {
			return err
		}
		if err := writeCheckpointLocation(ctx, tx, installation, location, previous); err != nil {
			return err
		}
		return writeCheckpointAudit(ctx, tx, installation, "checkpoint-destination-moved", map[string]any{
			"fingerprint": fingerprint, "destination": entry.Subject, "checkpoint": entry.Sequence, "forced": forced,
		})
	})
	var db *pgconn.PgError
	if errors.As(err, &db) && db.Code == "23505" && db.ConstraintName == "recovery_checkpoint_entries_pkey" {
		return ErrCheckpointMovedHead
	}
	return err
}

func (store *Store) CheckpointRestorePending(ctx context.Context, installation work.ID) (bool, error) {
	var pending bool
	err := store.checkpointTx(ctx, installation, pgx.ReadOnly, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM recovery_states WHERE installation_id=$1
			AND stage IN ('awaiting-checkpoint','checkpoint-unavailable'))`, postgresID(installation)).Scan(&pending)
		return databaseError("could not check recovery checkpoint stage", err)
	})
	return pending, err
}

func (store *Store) AuditCheckpointTransferBackup(ctx context.Context, installation work.ID, artifact, manifest work.Digest) error {
	if store.role != Recovery {
		return recovery.ErrCheckpoint
	}
	return store.checkpointTx(ctx, installation, pgx.ReadWrite, func(tx pgx.Tx) error {
		if artifact == (work.Digest{}) || manifest == (work.Digest{}) {
			return writeCheckpointAudit(ctx, tx, installation, "checkpoint-forced-backup-failed", map[string]any{})
		}
		return writeCheckpointAudit(ctx, tx, installation, "checkpoint-forced-backup", map[string]any{
			"artifact": artifact, "manifest": manifest,
		})
	})
}
