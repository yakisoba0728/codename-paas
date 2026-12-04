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
	verifier, err := NewCheckpointVerifier(installation, base, key)
	if err != nil {
		return base, err
	}
	return verifier.Replicate(ctx, dst, head, entries)
}

func (v *CheckpointVerifier) Replicate(ctx context.Context, dst CheckpointReplica, head Head, entries []Checkpoint) (Head, error) {
	if err := v.Verify(head, entries); err != nil {
		return v.Head(), err
	}
	for _, entry := range entries {
		body, err := json.Marshal(entry)
		if err != nil {
			return v.Head(), ErrCheckpoint
		}
		if err := dst.PutCheckpoint(ctx, entry.Sequence, body); err != nil {
			return v.Head(), err
		}
		if err := v.Accept(entry); err != nil {
			return v.Head(), err
		}
	}
	return v.Head(), nil
}

// ReadSuffix takes a trusted independent head so a missing tail cannot be
// mistaken for a complete checkpoint log.
func ReadSuffix(ctx context.Context, src CheckpointReplica, installation work.ID, base, head Head,
	key ed25519.PublicKey) ([]Checkpoint, error) {
	verifier, err := NewCheckpointVerifier(installation, base, key)
	if err != nil {
		return nil, err
	}
	return verifier.readSuffix(ctx, src, head)
}

func (v *CheckpointVerifier) readSuffix(ctx context.Context, src CheckpointReplica, head Head) ([]Checkpoint, error) {
	if !head.valid() || head.Sequence == 0 || head.Sequence < v.Head().Sequence {
		return nil, ErrCheckpoint
	}
	var entries []Checkpoint
	for v.Head().Sequence < head.Sequence {
		entry, err := decodeCheckpoint(ctx, src, v.Head().Sequence+1)
		if err != nil {
			return nil, err
		}
		if err := v.Accept(entry); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if v.Head() != head {
		return nil, ErrCheckpoint
	}
	return entries, nil
}

func decodeCheckpoint(ctx context.Context, src CheckpointReplica, sequence uint64) (Checkpoint, error) {
	body, err := src.GetCheckpoint(ctx, sequence)
	if err != nil {
		return Checkpoint{}, err
	}
	var entry Checkpoint
	if len(body) > 4096 || json.Unmarshal(body, &entry) != nil || entry.Sequence != sequence {
		return Checkpoint{}, ErrCheckpoint
	}
	return entry, nil
}
