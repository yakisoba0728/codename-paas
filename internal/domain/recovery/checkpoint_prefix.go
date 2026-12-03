package recovery

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
)

// CheckpointPage reads a page of signed backup entries after the given sequence.
type CheckpointPage func(context.Context, uint64) (CheckpointBatch, error)

// Validate the saved chain and every existing remote entry before putting any
// missing entry. In particular, a hole below the remote end is not repairable.
func supplementCheckpointPrefix(ctx context.Context, remote CheckpointReplica, installation work.ID,
	end uint64, saved Head, read CheckpointPage,
) error {
	if read == nil {
		return ErrCheckpoint
	}
	prefix, err := authenticateCheckpointPrefix(ctx, remote, installation, end, saved, read)
	if err != nil {
		return err
	}
	for prefix.Sequence < saved.Sequence {
		batch, err := savedCheckpointPage(ctx, read, prefix, saved)
		if err != nil {
			return err
		}
		prefix, err = Replicate(ctx, remote, installation, prefix, batch.Entries[len(batch.Entries)-1].Head, batch.Entries, batch.Key)
		if err != nil {
			return errors.Join(ErrCheckpoint, err)
		}
	}
	if prefix != saved {
		return ErrCheckpoint
	}
	return nil
}

func authenticateCheckpointPrefix(ctx context.Context, remote CheckpointReplica, installation work.ID,
	end uint64, saved Head, read CheckpointPage,
) (Head, error) {
	var head, prefix Head
	for head.Sequence < saved.Sequence {
		batch, err := savedCheckpointPage(ctx, read, head, saved)
		if err != nil {
			return Head{}, err
		}
		last := batch.Entries[len(batch.Entries)-1].Head
		if err := VerifyChain(installation, head, last, batch.Entries, batch.Key); err != nil {
			return Head{}, err
		}
		for _, expected := range batch.Entries {
			if expected.Sequence > end {
				break
			}
			actual, err := readEntry(ctx, remote, installation, prefix, batch.Key)
			if err != nil || actual.Head != expected.Head {
				return Head{}, errors.Join(ErrCheckpoint, err)
			}
			prefix = actual.Head
		}
		head = last
	}
	if head != saved || prefix.Sequence != end {
		return Head{}, ErrCheckpoint
	}
	return prefix, nil
}

func savedCheckpointPage(ctx context.Context, read CheckpointPage, base, saved Head) (CheckpointBatch, error) {
	batch, err := read(ctx, base.Sequence)
	if err != nil || len(batch.Entries) == 0 {
		return CheckpointBatch{}, errors.Join(ErrCheckpoint, err)
	}
	batch.Entries = batch.Entries[:min(uint64(len(batch.Entries)), saved.Sequence-base.Sequence)]
	return batch, nil
}
