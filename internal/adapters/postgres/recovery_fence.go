package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

// RecoveryFence contains the fresh public keys installed by the offline recovery operator.
type RecoveryFence struct {
	PreviousCPStopped bool
	NodeCA            *x509.Certificate
	WorkKey           ed25519.PublicKey
	Key               ed25519.PublicKey
	Sign              func([]byte) ([]byte, error)
	CheckpointFiles   CheckpointKeyFiles
	Proof             func(keyID string, previous, next work.Generation, manifest work.Digest) ([]byte, error)
}

func (s *RecoveryStore) Fence(ctx context.Context, installation work.ID, keys RecoveryFence) error {
	return s.lock(ctx, installation, func(tx pgx.Tx) error {
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		if !keys.PreviousCPStopped || state.Stage != recovery.AwaitingFence || state.Floor >= math.MaxInt64 {
			return recovery.ErrRestore
		}
		return installRecoveryFence(ctx, tx, state, keys)
	})
}

func installRecoveryFence(ctx context.Context, tx pgx.Tx, state recovery.State, keys RecoveryFence) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	caKey, err := validateRecoveryKeys(keys, now)
	if err != nil {
		return err
	}
	keyID, err := trustedRecoveryKey(ctx, tx, state.Installation, keys.Key, now)
	if err != nil {
		return err
	}
	if err := lockCheckpointAppend(ctx, tx, state.Installation); err != nil {
		return err
	}
	base, err := loadCheckpointHead(ctx, tx, state.Installation)
	if err != nil || base != state.Checkpoint {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	next := state.Floor + 1
	manifest := sha256.New()
	manifest.Write([]byte("codename/trust-manifest/1\x00"))
	manifest.Write(keys.NodeCA.Raw)
	manifest.Write(keys.WorkKey)
	proof, err := keys.Proof(keyID, state.Floor, next, work.Digest(manifest.Sum(nil)))
	if err != nil || len(proof) == 0 {
		return errors.Join(recovery.ErrRestore, err)
	}
	subject, err := (recovery.SubjectKey{Kind: recovery.SubjectInstallation, ID: state.Installation}).Ref()
	if err != nil {
		return err
	}
	entry, err := recovery.SignCheckpoint(base, state.Installation, next, recovery.TrustAdvanced, subject, now, keys.Sign)
	if err != nil || !entry.MatchesHead(state.Installation, entry.Head, keys.Key) {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	return commitRecoveryFence(ctx, tx, state, keys, caKey, proof, entry)
}

func validateRecoveryKeys(keys RecoveryFence, now time.Time) (ed25519.PublicKey, error) {
	ca := keys.NodeCA
	if ca == nil || len(ca.Raw) == 0 || !ca.BasicConstraintsValid || !ca.IsCA || !ca.NotAfter.After(now) ||
		ca.NotBefore.After(now) || ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.CheckSignatureFrom(ca) != nil ||
		len(keys.Key) != ed25519.PublicKeySize || len(keys.WorkKey) != ed25519.PublicKeySize || keys.Sign == nil || keys.Proof == nil {
		return nil, recovery.ErrRestore
	}
	caKey, ok := ca.PublicKey.(ed25519.PublicKey)
	if !ok || bytes.Equal(keys.WorkKey, make([]byte, ed25519.PublicKeySize)) || bytes.Equal(keys.Key, keys.WorkKey) || bytes.Equal(keys.Key, caKey) || bytes.Equal(keys.WorkKey, caKey) {
		return nil, recovery.ErrRestore
	}
	return caKey, nil
}

func trustedRecoveryKey(ctx context.Context, tx pgx.Tx, installation work.ID, key ed25519.PublicKey, now time.Time) (string, error) {
	var keyID string
	err := tx.QueryRow(ctx, `SELECT key_id FROM trust_keys WHERE installation_id=$1 AND purpose='recovery'
		AND public_key=$2 AND not_before<=$3 AND expires_at>$3 AND revoked_at IS NULL
		ORDER BY trust_generation DESC,key_id LIMIT 1`, postgresID(installation), []byte(key), now).Scan(&keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", recovery.ErrRestore
	}
	return keyID, databaseError("could not check recovery signing key", err)
}

func commitRecoveryFence(ctx context.Context, tx pgx.Tx, state recovery.State, keys RecoveryFence, caKey ed25519.PublicKey,
	proof []byte, entry recovery.Checkpoint) error {
	for _, key := range []struct {
		purpose string
		public  ed25519.PublicKey
	}{{"node-ca", caKey}, {"work-signing", keys.WorkKey}} {
		if err := insertFreshRecoveryKey(ctx, tx, entry, key.purpose, key.public, keys.NodeCA.NotAfter); err != nil {
			return err
		}
	}
	installation := postgresID(state.Installation)
	_, err := tx.Exec(ctx, `INSERT INTO trust_checkpoints(installation_id,trust_generation,revocation_sequence,checkpoint_digest,recovery_proof)
		SELECT id,$2,revocation_sequence,$3,$4 FROM installations WHERE id=$1`, installation, entry.Generation, entry.Digest[:], proof)
	if err != nil {
		return databaseError("could not record signed trust transition", err)
	}
	locked := recoveryTx{tx: tx, current: state}
	verifier, err := locked.CheckpointVerifier(ctx, keys.Key)
	if err != nil {
		return err
	}
	hadOnlineKey := len(verifier.OnlineKey()) != 0
	if err := appendVerifiedCheckpoint(ctx, tx, &verifier, entry); err != nil {
		return err
	}
	if hadOnlineKey || keys.CheckpointFiles != nil {
		if keys.CheckpointFiles == nil {
			return recovery.ErrCheckpoint
		}
		if err := quarantineCheckpointKeys(ctx, tx, state.Installation, keys.CheckpointFiles); err != nil {
			return err
		}
		if err := delegateCheckpoint(ctx, tx, &verifier, state.Installation, entry.Generation, entry.At, keys.Sign, keys.CheckpointFiles, nil); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE installations SET trust_generation=$2,issuance_locked=true WHERE id=$1`, installation, entry.Generation)
	if err != nil {
		return databaseError("could not fence the restored installation", err)
	}
	advanced := state
	advanced.Generation, advanced.Floor, advanced.Checkpoint = entry.Generation, entry.Generation, verifier.Head()
	advanced.Stage = recovery.AwaitingAdministrator
	if err := locked.SaveRecoveryState(ctx, advanced); err != nil {
		return err
	}
	return writeCheckpointAudit(ctx, tx, state.Installation, "restore.fence",
		map[string]any{"previousCPStopped": true, "previousGeneration": state.Floor, "restoredGeneration": state.Generation,
			"trustGeneration": advanced.Generation, "checkpoint": verifier.Head().Sequence})
}

func insertFreshRecoveryKey(ctx context.Context, tx pgx.Tx, entry recovery.Checkpoint, purpose string, key ed25519.PublicKey, expiry time.Time) error {
	digest := sha256.Sum256(key)
	keyID := purpose + "-" + hex.EncodeToString(digest[:16])
	rows, err := tx.Exec(ctx, `INSERT INTO trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS (SELECT FROM trust_keys WHERE installation_id=$1 AND public_key=$5)`,
		postgresID(entry.Installation), keyID, purpose, entry.Generation, []byte(key), entry.At, expiry)
	if err != nil {
		return databaseError("could not install the new generation key", err)
	}
	if rows.RowsAffected() != 1 {
		return recovery.ErrRestore
	}
	return nil
}

func (s *RecoveryStore) Unlock(ctx context.Context, installation work.ID, key ed25519.PublicKey, sign func([]byte) ([]byte, error)) error {
	if len(key) != ed25519.PublicKeySize || sign == nil {
		return recovery.ErrRestore
	}
	return s.lock(ctx, installation, func(tx pgx.Tx) error {
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		if state.Stage != recovery.AwaitingUnlock {
			return recovery.ErrRestore
		}
		if _, err := trustedRecoveryKey(ctx, tx, installation, key, time.Now().UTC()); err != nil {
			return err
		}
		proof := append([]byte("codename/recovery-unlock/1\x00"), installation[:]...)
		proof = binary.BigEndian.AppendUint64(proof, uint64(state.Generation))
		proof = append(proof, state.Checkpoint.Digest[:]...)
		signature, err := sign(proof)
		if err != nil || !ed25519.Verify(key, proof, signature) {
			return recovery.ErrRestore
		}
		confirmed, err := administratorRecovered(ctx, tx, state)
		if err != nil || !confirmed {
			return errors.Join(recovery.ErrRestore, err)
		}
		locked := recoveryTx{tx: tx, current: state}
		state.Stage = recovery.Unlocked
		if err := locked.SaveRecoveryState(ctx, state); err != nil {
			return err
		}
		return writeCheckpointAudit(ctx, tx, installation, "restore.unlock", map[string]any{"trustGeneration": state.Generation})
	})
}
