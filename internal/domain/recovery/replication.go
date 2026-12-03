package recovery

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type CheckpointReplica interface {
	PutCheckpoint(context.Context, uint64, []byte) error
	GetCheckpoint(context.Context, uint64) ([]byte, error)
}

type CheckpointEndpoint interface {
	CheckpointReplica
	CheckpointEnd(context.Context) (uint64, error)
}

type CheckpointLocation struct {
	Organization         work.ID
	Endpoint, Bucket     string
	VerifiedAt           time.Time
	CredentialGeneration uint64
}

type CheckpointBatch struct {
	Entries []Checkpoint
	Key     ed25519.PublicKey
}

// Replicate validates the batch before publishing it. Returning the last
// accepted head lets the caller persist progress across retries.
func Replicate(ctx context.Context, dst CheckpointReplica, installation work.ID, base, head Head,
	entries []Checkpoint, key ed25519.PublicKey) (Head, error) {
	if err := VerifyChain(installation, base, head, entries, key); err != nil {
		return base, err
	}
	for _, entry := range entries {
		body, err := json.Marshal(entry)
		if err != nil {
			return base, ErrCheckpoint
		}
		if err := dst.PutCheckpoint(ctx, entry.Sequence, body); err != nil {
			return base, err
		}
		base = entry.Head
	}
	return base, nil
}

// ReadSuffix takes a trusted independent head so a missing tail cannot be
// mistaken for a complete checkpoint log.
func ReadSuffix(ctx context.Context, src CheckpointReplica, installation work.ID, base, head Head,
	key ed25519.PublicKey) ([]Checkpoint, error) {
	if !base.valid() || !head.valid() || head.Sequence == 0 || head.Sequence < base.Sequence ||
		len(key) != ed25519.PublicKeySize || installation == (work.ID{}) {
		return nil, ErrCheckpoint
	}
	var entries []Checkpoint
	for base.Sequence < head.Sequence {
		entry, err := readEntry(ctx, src, installation, base, key)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
		base = entry.Head
	}
	if base != head {
		return nil, ErrCheckpoint
	}
	return entries, nil
}

func readEntry(ctx context.Context, src CheckpointReplica, installation work.ID, base Head, key ed25519.PublicKey) (Checkpoint, error) {
	body, err := src.GetCheckpoint(ctx, base.Sequence+1)
	if err != nil {
		return Checkpoint{}, err
	}
	var entry Checkpoint
	if len(body) > 4096 || json.Unmarshal(body, &entry) != nil || !entry.verify(installation, base, key) {
		return Checkpoint{}, ErrCheckpoint
	}
	return entry, nil
}
