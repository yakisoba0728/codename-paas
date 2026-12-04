package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func archivedCheckpointKey(ctx context.Context, tx pgx.Tx) (*ports.BackupCheckpointKey, error) {
	var key ports.BackupCheckpointKey
	rows, err := tx.Query(ctx, `SELECT c.installation_id,c.trust_generation,k.public_key
		FROM (SELECT DISTINCT ON (installation_id) installation_id,trust_generation,subject_ref,event_kind
			FROM codename.recovery_checkpoint_entries WHERE event_kind IN ('checkpoint-key-delegated','trust-advanced')
			ORDER BY installation_id,sequence DESC) c
		LEFT JOIN codename.trust_keys k ON (k.installation_id,k.trust_generation,k.key_id)=
			(c.installation_id,c.trust_generation,split_part(c.subject_ref,'/',4))
			AND k.purpose='checkpoint-signing' AND k.revoked_at IS NULL
		WHERE c.event_kind='checkpoint-key-delegated' LIMIT 2`)
	if err != nil {
		return nil, databaseError("could not read the archived checkpoint key", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, databaseError("could not read the archived checkpoint key", rows.Err())
	}
	if err := rows.Scan(&key.Installation, &key.Generation, &key.Public); err != nil {
		return nil, databaseError("could not decode the archived checkpoint key", err)
	}
	if rows.Next() || len(key.Public) != ed25519.PublicKeySize {
		return nil, recovery.ErrCheckpoint
	}
	return &key, databaseError("could not finish reading the archived checkpoint key", rows.Err())
}

func VerifyArchivedCheckpointKey(ctx context.Context, dsn string, installation work.ID,
	root ed25519.PublicKey,
) (CheckpointKeyRef, error) {
	return verifyArchivedCheckpointKey(ctx, dsn, installation, root, false, nil)
}

func VerifyRehearsedBackup(ctx context.Context, dsn, reader, passfile string, installation work.ID,
	root ed25519.PublicKey, expected ports.BackupDatabaseEvidence,
) (CheckpointKeyRef, error) {
	connection := dsn
	if reader != "" {
		if !SameRestoreDatabase(dsn, reader) {
			return CheckpointKeyRef{}, errcode.REQ006
		}
		connection = reader
	}
	connection, err := backupTargetConnection(connection, passfile)
	if err != nil {
		return CheckpointKeyRef{}, err
	}
	return verifyArchivedCheckpointKey(ctx, connection, installation, root, reader != "", &expected)
}

func verifyArchivedCheckpointKey(ctx context.Context, dsn string, installation work.ID,
	root ed25519.PublicKey, backupLogin bool, expected *ports.BackupDatabaseEvidence,
) (CheckpointKeyRef, error) {
	timeout := 20 * time.Second
	if expected != nil {
		timeout = 20 * time.Minute
	}
	var ref CheckpointKeyRef
	err := onExternalDatabase(ctx, dsn, timeout, func(ctx context.Context, conn *pgx.Conn) error {
		return pgx.BeginTxFunc(ctx, conn, databaseEvidenceSnapshot, func(tx pgx.Tx) error {
			if backupLogin {
				if _, err := tx.Exec(ctx, `SET LOCAL ROLE codename_backup`); err != nil {
					return err
				}
			}
			if expected != nil {
				if err := verifyRestoredDatabaseEvidence(ctx, tx, *expected); err != nil {
					return err
				}
			}
			var err error
			ref, err = readVerifiedArchiveCheckpoint(ctx, tx, installation, root)
			return err
		})
	})
	return ref, archivedCheckpointFailure(err)
}

func readVerifiedArchiveCheckpoint(ctx context.Context, tx pgx.Tx, installation work.ID,
	root ed25519.PublicKey,
) (CheckpointKeyRef, error) {
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=codename,pg_catalog`); err != nil {
		return CheckpointKeyRef{}, err
	}
	key, err := archivedCheckpointKey(ctx, tx)
	if err != nil || key == nil {
		return CheckpointKeyRef{}, err
	}
	if key.Installation != installation {
		return CheckpointKeyRef{}, recovery.ErrCheckpoint
	}
	head, err := loadCheckpointHead(ctx, tx, installation)
	if err != nil {
		return CheckpointKeyRef{}, err
	}
	verifier, err := verifyStoredCheckpoints(ctx, tx, installation, head, root)
	if err != nil || head.Generation != key.Generation || !ed25519.PublicKey(key.Public).Equal(verifier.OnlineKey()) {
		return CheckpointKeyRef{}, errors.Join(recovery.ErrCheckpoint, err)
	}
	return CheckpointKeyRef{installation, key.Generation, key.Public}, nil
}

func (store *Store) ActiveCheckpointKey(ctx context.Context, installation work.ID, root ed25519.PublicKey) (CheckpointKeyRef, error) {
	var ref CheckpointKeyRef
	err := store.checkpointTx(ctx, installation, pgx.ReadOnly, func(tx pgx.Tx) error {
		head, err := loadCheckpointHead(ctx, tx, installation)
		if err != nil || head.Sequence == 0 {
			return err
		}
		verifier, err := verifyStoredCheckpoints(ctx, tx, installation, head, root)
		if err != nil {
			return err
		}
		ref = CheckpointKeyRef{installation, head.Generation, verifier.OnlineKey()}
		return nil
	})
	return ref, archivedCheckpointFailure(err)
}

// A failed database read can accompany ErrCheckpoint during chain verification.
// The archive is unverified until the read succeeds.
func archivedCheckpointFailure(err error) error {
	var connect *pgconn.ConnectError
	var query *operationError
	if errors.As(err, &connect) || errors.As(err, &query) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return BackupDatabaseFailure(err)
	}
	return err
}
