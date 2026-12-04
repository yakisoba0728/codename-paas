package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type wrappedCheckpointKey struct {
	Version      int             `json:"version"`
	Installation work.ID         `json:"installation"`
	Generation   work.Generation `json:"trust_generation"`
	KeyID        string          `json:"key_id"`
	Seed         string          `json:"seed_hex"`
}

func CheckpointRecipientValid(recipient string) bool {
	key, err := age.ParseHybridRecipient(recipient)
	return err == nil && key.String() == recipient
}

func CheckpointRecipient(identity secretvalue.Value) (string, error) {
	key, err := recoveryIdentity(identity)
	if err != nil {
		return "", err
	}
	return key.Recipient().String(), nil
}

func WrapCheckpointKey(ref ports.BackupCheckpointKey, seed []byte, recipient string) ([]byte, error) {
	public, err := age.ParseHybridRecipient(recipient)
	if err != nil || !checkpointSeedMatches(ref, seed) {
		return nil, ErrIntegrity
	}
	var ciphertext bytes.Buffer
	writer, err := age.Encrypt(&ciphertext, public)
	if err != nil {
		return nil, ErrIntegrity
	}
	keyID := work.Digest(sha256.Sum256(ref.Public)).String()
	if err := json.NewEncoder(writer).Encode(wrappedCheckpointKey{1, ref.Installation, ref.Generation, keyID, hex.EncodeToString(seed)}); err != nil {
		return nil, ErrIntegrity
	}
	if err := writer.Close(); err != nil {
		return nil, ErrIntegrity
	}
	return ciphertext.Bytes(), nil
}

func OpenCheckpointKey(raw []byte, identity secretvalue.Value, ref ports.BackupCheckpointKey) ([]byte, error) {
	if len(raw) == 0 || len(ref.Public) != ed25519.PublicKeySize {
		return nil, ErrIntegrity
	}
	key, err := recoveryIdentity(identity)
	if err != nil {
		return nil, err
	}
	plain, err := age.Decrypt(bytes.NewReader(raw), key)
	if err != nil {
		return nil, ErrIntegrity
	}
	data, err := io.ReadAll(io.LimitReader(plain, 4097))
	defer clear(data)
	var wrapped wrappedCheckpointKey
	keyID := work.Digest(sha256.Sum256(ref.Public)).String()
	if err != nil || len(data) > 4096 || jsonv2.Unmarshal(data, &wrapped, jsonv2.RejectUnknownMembers(true)) != nil ||
		wrapped.Version != 1 || wrapped.Installation != ref.Installation || wrapped.Generation != ref.Generation ||
		wrapped.KeyID != keyID || len(wrapped.Seed) != 2*ed25519.SeedSize {
		return nil, ErrIntegrity
	}
	seed, err := hex.DecodeString(wrapped.Seed)
	if err != nil || hex.EncodeToString(seed) != wrapped.Seed || !checkpointSeedMatches(ref, seed) {
		clear(seed)
		return nil, ErrIntegrity
	}
	return seed, nil
}

func checkpointSeedMatches(ref ports.BackupCheckpointKey, seed []byte) bool {
	if ref.Installation == (work.ID{}) || ref.Generation == 0 || len(seed) != ed25519.SeedSize {
		return false
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	return ed25519.PublicKey(ref.Public).Equal(key.Public())
}
