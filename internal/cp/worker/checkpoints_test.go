package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
)

var errRemoteUnavailable = errors.New("fixture remote unavailable")
var errRemoteConflict = errors.New("fixture remote checkpoint conflict")

type checkpointFixture struct {
	recovery.CheckpointBatch
	now    time.Time
	audit  []string
	remote map[uint64][]byte
	failed bool
	calls  int
}

func (f *checkpointFixture) ReadCheckpointLocation(context.Context, work.ID) (recovery.CheckpointLocation, error) {
	return recovery.CheckpointLocation{Bucket: "checkpoint", VerifiedAt: f.now}, nil
}

func (f *checkpointFixture) ReadCheckpointBatch(_ context.Context, _ work.ID, seq uint64) (recovery.CheckpointBatch, error) {
	batch := f.CheckpointBatch
	batch.Entries = batch.Entries[seq:]
	return batch, nil
}

func (f *checkpointFixture) AuditCheckpointReplication(_ context.Context, _ work.ID, action string, _ uint64) error {
	f.audit = append(f.audit, action)
	return nil
}

func (f *checkpointFixture) PutCheckpoint(_ context.Context, seq uint64, raw []byte) error {
	if f.failed {
		return errRemoteUnavailable
	}
	if old, present := f.remote[seq]; present && !bytes.Equal(old, raw) {
		return errRemoteConflict
	}
	f.remote[seq] = raw
	return nil
}

func (f *checkpointFixture) GetCheckpoint(_ context.Context, seq uint64) ([]byte, error) {
	return f.remote[seq], nil
}

func (f *checkpointFixture) CheckpointEnd(context.Context) (uint64, error) {
	var latest uint64
	for seq := range f.remote {
		latest = max(seq, latest)
	}
	return latest, nil
}

func newCheckpointFixture(t *testing.T) (*checkpointFixture, CheckpointWorker) {
	t.Helper()
	installation := work.ID{1}
	now := time.Now().UTC().Truncate(time.Microsecond)
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(signer) })
	entry, err := recovery.SignCheckpoint(recovery.Head{}, installation, 1, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+installation.String()), now, func(raw []byte) ([]byte, error) {
			return ed25519.Sign(signer, raw), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	fixture := &checkpointFixture{now: now, remote: make(map[uint64][]byte)}
	fixture.CheckpointBatch = recovery.CheckpointBatch{Entries: []recovery.Checkpoint{entry}, Key: key}
	poller := CheckpointWorker{Installation: installation, Source: fixture, IsConflict: func(err error) bool {
		return errors.Is(err, errRemoteConflict)
	}, Open: func(recovery.CheckpointLocation) (recovery.CheckpointEndpoint, func(), error) {
		fixture.calls++
		return fixture, func() {}, nil
	}}
	return fixture, poller
}

func TestCheckpointReplicationReloadsAndAuditsDelayOnce(t *testing.T) {
	f, w := newCheckpointFixture(t)
	f.failed = true
	for _, after := range []time.Duration{30, 60, 90, 120} {
		if err := w.ReplicateOnce(t.Context(), f.now.Add(after*time.Second)); !errors.Is(err, errRemoteUnavailable) {
			t.Fatalf("remote outage did not leave a pending checkpoint: %v", err)
		}
	}
	f.failed = false
	if err := w.ReplicateOnce(t.Context(), f.now.Add(150*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.audit, []string{"checkpoint-replication-delayed", "checkpoint-replication-recovered"}) ||
		len(f.remote) != 1 || f.calls != 5 {
		t.Fatalf("checkpoint retry or audit diverged: calls=%d records=%d audit=%v", f.calls, len(f.remote), f.audit)
	}
}

func TestCheckpointReplicationAuditsForkAndStops(t *testing.T) {
	f, w := newCheckpointFixture(t)
	f.remote[1] = []byte("previously published different checkpoint")
	for range 2 {
		if err := w.ReplicateOnce(t.Context(), f.now); !errors.Is(err, ErrCheckpointFork) {
			t.Fatalf("worker continued past a fork: %v", err)
		}
	}
	if f.calls != 1 || !slices.Equal(f.audit, []string{"checkpoint-replication-fork"}) {
		t.Fatalf("the worker did not stop at a single audited fork: calls=%d audit=%v", f.calls, f.audit)
	}
	want, err := json.Marshal(f.Entries[0])
	if err != nil || bytes.Equal(want, f.remote[1]) {
		t.Fatal("the previously published checkpoint was overwritten")
	}
}
