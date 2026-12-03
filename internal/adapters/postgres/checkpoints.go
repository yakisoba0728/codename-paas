package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

const storedCheckpointHeadSQL = `
SELECT sequence, trust_generation, entry_digest FROM recovery_checkpoint_entries
WHERE installation_id = $1 ORDER BY sequence DESC LIMIT 1`

func loadCheckpointHead(ctx context.Context, tx pgx.Tx, installation work.ID) (recovery.Head, error) {
	var head recovery.Head
	var digest []byte
	err := tx.QueryRow(ctx, storedCheckpointHeadSQL, postgresID(installation)).Scan(&head.Sequence, &head.Generation, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return recovery.Head{}, nil
	}
	if err != nil {
		return recovery.Head{}, databaseError("could not read checkpoint head", err)
	}
	if len(digest) != len(head.Digest) || head.Sequence == 0 || head.Generation == 0 {
		return recovery.Head{}, recovery.ErrCheckpoint
	}
	copy(head.Digest[:], digest)
	return head, nil
}

func (tx *recoveryTx) AppendCheckpointSuffix(ctx context.Context, entries []recovery.Checkpoint, key ed25519.PublicKey) error {
	installation := tx.current.Installation
	base, err := loadCheckpointHead(ctx, tx.tx, installation)
	if err != nil {
		return err
	}
	if base != tx.current.Checkpoint {
		return recovery.ErrCheckpoint
	}
	for _, entry := range entries {
		result, err := tx.tx.Exec(ctx, appendCheckpointSQL, postgresID(installation), entry.Sequence, entry.Generation,
			entry.Kind, entry.Subject, entry.At, entry.Previous[:], entry.Digest[:], []byte(key), entry.Signature)
		if err != nil {
			return databaseError("could not append verified checkpoint", err)
		}
		if result.RowsAffected() != 1 {
			return recovery.ErrCheckpoint
		}
	}
	return nil
}

const appendCheckpointSQL = `
INSERT INTO recovery_checkpoint_entries (installation_id, sequence, trust_generation, event_kind, subject_ref,
    occurred_at, previous_digest, entry_digest, key_id, signature)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,key_id,$10 FROM trust_keys
WHERE installation_id = $1 AND purpose = 'recovery' AND public_key = $9
    AND not_before <= $6 AND expires_at > $6 AND (revoked_at IS NULL OR revoked_at > $6)
ORDER BY trust_generation DESC, key_id LIMIT 1`

func (store *Store) ReadCheckpointLocation(ctx context.Context, installation work.ID) (recovery.CheckpointLocation, error) {
	var location recovery.CheckpointLocation
	err := store.checkpointTx(ctx, installation, pgx.ReadOnly, func(tx pgx.Tx) error {
		var verified *time.Time
		err := tx.QueryRow(ctx, `SELECT org_id, endpoint, bucket, verified_at, credential_generation FROM recovery_checkpoint_destinations
			WHERE installation_id=$1`, postgresID(installation)).Scan(&location.Organization, &location.Endpoint, &location.Bucket, &verified, &location.CredentialGeneration)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not read checkpoint destination", err)
		}
		if verified != nil {
			location.VerifiedAt = verified.UTC()
		}
		return nil
	})
	return location, err
}

func (store *Store) SaveCheckpointLocation(ctx context.Context, installation work.ID, location recovery.CheckpointLocation, previous uint64, fingerprint string) error {
	if store.role != Recovery || location.VerifiedAt.IsZero() || location.Organization == (work.ID{}) ||
		location.Endpoint == "" || location.Bucket == "" || len(fingerprint) != 16 ||
		previous >= math.MaxInt64 || location.CredentialGeneration != previous+1 {
		return recovery.ErrCheckpoint
	}
	return store.checkpointTx(ctx, installation, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := writeCheckpointLocation(ctx, tx, installation, location, previous); err != nil {
			return err
		}
		return writeCheckpointAudit(ctx, tx, installation, "checkpoint-destination-set", map[string]any{"fingerprint": fingerprint})
	})
}

func writeCheckpointLocation(ctx context.Context, tx pgx.Tx, installation work.ID, location recovery.CheckpointLocation, previous uint64) error {
	result, err := tx.Exec(ctx, `INSERT INTO recovery_checkpoint_destinations
		(installation_id, org_id, endpoint, bucket, verified_at, credential_generation)
		SELECT $1,$2,$3,$4,$5,$6 WHERE $7::bigint=0 OR EXISTS (
			SELECT FROM recovery_checkpoint_destinations WHERE installation_id=$1 AND credential_generation=$7)
		ON CONFLICT (installation_id) DO UPDATE SET org_id=excluded.org_id, endpoint=excluded.endpoint,
			bucket=excluded.bucket, verified_at=excluded.verified_at, credential_generation=excluded.credential_generation
		WHERE recovery_checkpoint_destinations.credential_generation=$7`,
		postgresID(installation), postgresID(location.Organization), location.Endpoint, location.Bucket, location.VerifiedAt,
		location.CredentialGeneration, previous)
	if err != nil {
		return databaseError("could not save checkpoint destination", err)
	}
	if result.RowsAffected() != 1 {
		return recovery.ErrCheckpoint
	}
	return nil
}

func (store *Store) ReadCheckpointHead(ctx context.Context, installation work.ID) (recovery.Head, error) {
	var head recovery.Head
	err := store.checkpointTx(ctx, installation, pgx.ReadOnly, func(tx pgx.Tx) error {
		var err error
		head, err = loadCheckpointHead(ctx, tx, installation)
		return err
	})
	return head, err
}

func (store *Store) ReadCheckpointBatch(ctx context.Context, installation work.ID, after uint64) (recovery.CheckpointBatch, error) {
	var batch recovery.CheckpointBatch
	err := store.checkpointTx(ctx, installation, pgx.ReadOnly, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.sequence, c.trust_generation, c.event_kind, c.subject_ref, c.occurred_at,
				c.previous_digest, c.entry_digest, c.signature, k.public_key
			FROM recovery_checkpoint_entries c JOIN trust_keys k USING (installation_id, key_id)
			WHERE c.installation_id=$1 AND c.sequence > $2 AND k.purpose = 'recovery' ORDER BY c.sequence LIMIT 64`,
			postgresID(installation), after)
		if err != nil {
			return databaseError("could not read checkpoint entries", err)
		}
		defer rows.Close()
		batch, err = scanCheckpointBatch(rows, installation)
		return err
	})
	return batch, err
}

func scanCheckpointBatch(rows pgx.Rows, installation work.ID) (recovery.CheckpointBatch, error) {
	var batch recovery.CheckpointBatch
	for rows.Next() {
		entry := recovery.Checkpoint{Installation: installation}
		var previous, digest, key []byte
		if err := rows.Scan(&entry.Sequence, &entry.Generation, &entry.Kind, &entry.Subject, &entry.At,
			&previous, &digest, &entry.Signature, &key); err != nil {
			return recovery.CheckpointBatch{}, databaseError("could not read checkpoint entry", err)
		}
		if len(previous) != len(entry.Previous) || len(digest) != len(entry.Digest) || len(key) != ed25519.PublicKeySize {
			return recovery.CheckpointBatch{}, recovery.ErrCheckpoint
		}
		if len(batch.Entries) > 0 && !bytes.Equal(key, batch.Key) {
			break
		}
		entry.At = entry.At.UTC()
		copy(entry.Previous[:], previous)
		copy(entry.Digest[:], digest)
		batch.Key = key
		batch.Entries = append(batch.Entries, entry)
	}
	return batch, databaseError("could not finish reading checkpoints", rows.Err())
}

func (store *Store) AuditCheckpointReplication(ctx context.Context, installation work.ID, action string, sequence uint64) error {
	if store.role != Worker || (action != "checkpoint-replication-delayed" &&
		action != "checkpoint-replication-recovered" && action != "checkpoint-replication-fork") {
		return recovery.ErrCheckpoint
	}
	return store.checkpointTx(ctx, installation, pgx.ReadWrite, func(tx pgx.Tx) error {
		return writeCheckpointAudit(ctx, tx, installation, action, map[string]any{"sequence": sequence})
	})
}

func (store *Store) checkpointTx(ctx context.Context, installation work.ID, mode pgx.TxAccessMode, run func(pgx.Tx) error) error {
	if (store.role != Worker && store.role != Recovery) || installation == (work.ID{}) ||
		(store.installation != (work.ID{}) && store.installation != installation) {
		return recovery.ErrCheckpoint
	}
	bound := func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
			return databaseError("could not bind checkpoint installation", err)
		}
		return run(tx)
	}
	options := pgx.TxOptions{AccessMode: mode}
	if session, ok := ctx.Value(checkpointLockContextKey{}).(checkpointSession); ok {
		if session.store != store || session.installation != installation {
			return recovery.ErrCheckpoint
		}
		return session.transaction(ctx, options, bound)
	}
	return store.inTx(ctx, options, bound)
}

func writeCheckpointAudit(ctx context.Context, tx pgx.Tx, installation work.ID, action string, fields map[string]any) error {
	request, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return databaseError("could not audit checkpoint action", sqlgen.New(tx).WriteInstallationAudit(ctx, sqlgen.WriteInstallationAuditParams{
		InstallationID: postgresID(installation), RequestID: postgresID(request),
		Action: action, Decision: "observed", SafeFields: data,
	}))
}
