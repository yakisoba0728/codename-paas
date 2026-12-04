package recovery

import (
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
)

// CheckpointPage reads a page of signed backup entries after the given sequence.
type CheckpointPage func(context.Context, uint64) (CheckpointBatch, error)

// Validate the saved chain and every existing remote entry before putting any
// missing entry. In particular, a hole below the remote end is not repairable.
func supplementCheckpointPrefix(ctx context.Context, remote CheckpointReplica, installation work.ID,
	end uint64, saved Head, key ed25519.PublicKey, read CheckpointPage,
) error {
	if read == nil {
		return ErrCheckpoint
	}
	_, remoteVerifier, err := authenticateCheckpointPrefix(ctx, remote, installation, end, saved, key, read)
	if err != nil {
		return err
	}
	for remoteVerifier.Head().Sequence < saved.Sequence {
		batch, err := savedCheckpointPage(ctx, read, remoteVerifier.Head(), saved)
		if err != nil {
			return err
		}
		if _, err := remoteVerifier.Replicate(ctx, remote, batch.Entries[len(batch.Entries)-1].Head, batch.Entries); err != nil {
			return errors.Join(ErrCheckpoint, err)
		}
	}
	if remoteVerifier.Head() != saved {
		return ErrCheckpoint
	}
	return nil
}

func authenticateCheckpointPrefix(ctx context.Context, remote CheckpointReplica, installation work.ID,
	end uint64, saved Head, key ed25519.PublicKey, read CheckpointPage,
) (CheckpointVerifier, CheckpointVerifier, error) {
	verifier, err := NewCheckpointVerifier(installation, Head{}, key)
	if err != nil {
		return CheckpointVerifier{}, CheckpointVerifier{}, err
	}
	prefix := verifier
	for verifier.Head().Sequence < saved.Sequence {
		batch, err := savedCheckpointPage(ctx, read, verifier.Head(), saved)
		if err != nil {
			return verifier, prefix, err
		}
		for _, expected := range batch.Entries {
			if err := verifier.Accept(expected); err != nil {
				return verifier, prefix, err
			}
			if expected.Sequence > end {
				continue
			}
			actual, err := decodeCheckpoint(ctx, remote, expected.Sequence)
			if err != nil || prefix.Accept(actual) != nil || actual.Head != expected.Head {
				return verifier, prefix, errors.Join(ErrCheckpoint, err)
			}
		}
	}
	if verifier.Head() != saved || prefix.Head().Sequence != end {
		return verifier, prefix, ErrCheckpoint
	}
	return verifier, prefix, nil
}

// CheckpointPrefix proves the complete stored prefix against an independently trusted head.
func CheckpointPrefix(ctx context.Context, installation work.ID, saved Head, key ed25519.PublicKey,
	read CheckpointPage,
) (CheckpointVerifier, error) {
	verifier, err := NewCheckpointVerifier(installation, Head{}, key)
	if err != nil || !saved.valid() {
		return verifier, ErrCheckpoint
	}
	for verifier.Head().Sequence < saved.Sequence {
		batch, err := savedCheckpointPage(ctx, read, verifier.Head(), saved)
		if err != nil {
			return verifier, err
		}
		for _, entry := range batch.Entries {
			if err := verifier.Accept(entry); err != nil {
				return verifier, err
			}
		}
	}
	if verifier.Head() != saved {
		return verifier, ErrCheckpoint
	}
	return verifier, nil
}

func savedCheckpointPage(ctx context.Context, read CheckpointPage, base, saved Head) (CheckpointBatch, error) {
	batch, err := read(ctx, base.Sequence)
	if err != nil || len(batch.Entries) == 0 {
		return CheckpointBatch{}, errors.Join(ErrCheckpoint, err)
	}
	batch.Entries = batch.Entries[:min(uint64(len(batch.Entries)), saved.Sequence-base.Sequence)]
	return batch, nil
}
