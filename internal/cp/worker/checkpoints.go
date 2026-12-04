package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	checkpointInterval = 30 * time.Second
	checkpointDelay    = 60 * time.Second
)

var ErrCheckpointFork = errors.New("checkpoint log diverged from its destination")

type CheckpointSource interface {
	ReadCheckpointLocation(context.Context, work.ID) (recovery.CheckpointLocation, error)
	ReadCheckpointBatch(context.Context, work.ID, uint64) (recovery.CheckpointBatch, error)
	AuditCheckpointReplication(context.Context, work.ID, string, uint64) error
}

type CheckpointWorker struct {
	Source       CheckpointSource
	Open         func(recovery.CheckpointLocation) (recovery.CheckpointEndpoint, func(), error)
	Installation work.ID
	IsConflict   func(error) bool
	Watch        func(string)
	Lock         func(context.Context, work.ID, func(context.Context) error) (bool, error)

	location             recovery.CheckpointLocation
	base                 recovery.Head
	verifier             recovery.CheckpointVerifier
	initialized, delayed bool
	forked, forkAudited  bool
	forkSequence         uint64
}

func (w *CheckpointWorker) Run(ctx context.Context) error {
	ticker := time.NewTicker(checkpointInterval)
	defer ticker.Stop()
	for {
		cycle, cancel := context.WithTimeout(ctx, checkpointInterval-time.Second)
		err := w.ReplicateOnce(cycle, time.Now())
		cancel()
		if err != nil && ctx.Err() == nil && w.Watch != nil {
			w.Watch("checkpoint replication incomplete")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (w *CheckpointWorker) ReplicateOnce(ctx context.Context, now time.Time) error {
	if w.Source == nil || w.Open == nil || w.IsConflict == nil || w.Installation == (work.ID{}) || now.IsZero() {
		return recovery.ErrCheckpoint
	}
	if w.Lock != nil {
		_, err := w.Lock(ctx, w.Installation, func(ctx context.Context) error {
			return w.replicateCycle(ctx, now)
		})
		return err
	}
	return w.replicateCycle(ctx, now)
}

func (w *CheckpointWorker) replicateCycle(ctx context.Context, now time.Time) error {
	location, err := w.Source.ReadCheckpointLocation(ctx, w.Installation)
	if err != nil || location.VerifiedAt.IsZero() {
		return err
	}
	w.selectLocation(location)
	if w.forked {
		return w.noteFork(ctx)
	}
	batch, err := w.Source.ReadCheckpointBatch(ctx, w.Installation, w.base.Sequence)
	if err != nil {
		return err
	}
	remaining, err := w.replicate(ctx, location, batch)
	if w.forked {
		return errors.Join(err, w.noteFork(ctx))
	}
	return errors.Join(err, w.noteDelay(ctx, now, remaining, err))
}

func (w *CheckpointWorker) selectLocation(location recovery.CheckpointLocation) {
	location.VerifiedAt = time.Time{}
	if location == w.location {
		return
	}
	w.location, w.base = location, recovery.Head{}
	w.verifier = recovery.CheckpointVerifier{}
	w.initialized, w.delayed, w.forked, w.forkAudited = false, false, false, false
	w.forkSequence = 0
}

func (w *CheckpointWorker) replicate(ctx context.Context, location recovery.CheckpointLocation, batch recovery.CheckpointBatch) ([]recovery.Checkpoint, error) {
	remote, closeRemote, err := w.Open(location)
	if err != nil {
		return batch.Entries, err
	}
	defer closeRemote()
	if !w.initialized {
		if err := w.resume(ctx, remote); err != nil {
			return batch.Entries, err
		}
		if w.base.Sequence != 0 {
			batch, err = w.Source.ReadCheckpointBatch(ctx, w.Installation, w.base.Sequence)
			if err != nil {
				return nil, err
			}
		}
	}
	if len(batch.Entries) == 0 {
		return nil, nil
	}
	previous := w.base.Sequence
	if !w.verifier.Initialized() {
		w.verifier, err = recovery.NewCheckpointVerifier(w.Installation, w.base, batch.Key)
		if err != nil {
			return batch.Entries, err
		}
	}
	w.base, err = w.verifier.Replicate(ctx, remote, batch.Entries[len(batch.Entries)-1].Head, batch.Entries)
	if w.IsConflict(err) {
		return nil, w.markFork(w.base.Sequence + 1)
	}
	return batch.Entries[w.base.Sequence-previous:], err
}

func (w *CheckpointWorker) resume(ctx context.Context, remote recovery.CheckpointEndpoint) error {
	sequence, err := remote.CheckpointEnd(ctx)
	if err != nil {
		return err
	}
	if sequence != 0 {
		if err := w.matchRemoteHead(ctx, remote, sequence); err != nil {
			return err
		}
	}
	w.initialized = true
	return nil
}

func (w *CheckpointWorker) matchRemoteHead(ctx context.Context, remote recovery.CheckpointEndpoint, sequence uint64) error {
	batch, err := w.Source.ReadCheckpointBatch(ctx, w.Installation, sequence-1)
	if err != nil {
		return err
	}
	if len(batch.Entries) == 0 || batch.Entries[0].Sequence != sequence {
		return w.markFork(sequence)
	}
	remoteBody, err := remote.GetCheckpoint(ctx, sequence)
	if err != nil {
		return err
	}
	entry := batch.Entries[0]
	localBody, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if !bytes.Equal(remoteBody, localBody) {
		return w.markFork(sequence)
	}
	verifier, err := recovery.CheckpointPrefix(ctx, w.Installation, entry.Head, batch.Key, func(ctx context.Context, after uint64) (recovery.CheckpointBatch, error) {
		return w.Source.ReadCheckpointBatch(ctx, w.Installation, after)
	})
	if err != nil {
		return err
	}
	w.verifier, w.base = verifier, entry.Head
	return nil
}

func (w *CheckpointWorker) markFork(sequence uint64) error {
	w.forked, w.forkSequence = true, sequence
	return ErrCheckpointFork
}

func (w *CheckpointWorker) noteFork(ctx context.Context) error {
	if w.forkAudited {
		return ErrCheckpointFork
	}
	if err := w.audit(ctx, "checkpoint-replication-fork", w.forkSequence); err != nil {
		return err
	}
	w.forkAudited = true
	return ErrCheckpointFork
}

func (w *CheckpointWorker) noteDelay(ctx context.Context, now time.Time, remaining []recovery.Checkpoint, failure error) error {
	if !w.delayed && len(remaining) != 0 && now.Sub(remaining[0].At) > checkpointDelay {
		if err := w.audit(ctx, "checkpoint-replication-delayed", remaining[0].Sequence); err != nil {
			return err
		}
		w.delayed = true
	}
	if w.delayed && failure == nil && len(remaining) == 0 {
		if err := w.audit(ctx, "checkpoint-replication-recovered", w.base.Sequence); err != nil {
			return err
		}
		w.delayed = false
	}
	return nil
}

func (w *CheckpointWorker) audit(ctx context.Context, action string, sequence uint64) error {
	audit, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := w.Source.AuditCheckpointReplication(audit, w.Installation, action, sequence); err != nil {
		return err
	}
	if w.Watch != nil {
		w.Watch(action)
	}
	return nil
}
