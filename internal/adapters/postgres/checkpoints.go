package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/codename-dev/codename/internal/domain/recovery"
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
