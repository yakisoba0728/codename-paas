package recovery_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
)

type recoveryBucket struct {
	replica
	intents []recovery.Handover
}

func (r recoveryBucket) CheckpointEnd(context.Context) (uint64, error) {
	var end uint64
	for sequence := range r.replica {
		end = max(end, sequence)
	}
	return end, nil
}
func (r recoveryBucket) ListHandovers(context.Context) (map[string][]byte, error) {
	objects := make(map[string][]byte, len(r.intents))
	for _, intent := range r.intents {
		raw, err := json.Marshal(intent)
		if err != nil {
			return nil, err
		}
		objects[intent.Name()] = raw
	}
	return objects, nil
}

func TestFollowCheckpointHandovers(t *testing.T) {
	key, sign := newSigningKey(t)
	first, err := recovery.SignCheckpoint(recovery.Head{}, installation, 1, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+installation.String()), now, sign)
	must(t, err)
	base := first.Head
	a := recovery.DestinationID("https://s3.example.test", "a")
	b := recovery.DestinationID("https://s3.example.test", "b")
	c := recovery.DestinationID("https://s3.example.test", "c")
	d := recovery.DestinationID("https://s3.example.test", "d")

	move := func(base recovery.Head, source, target work.Digest) (recovery.Handover, recovery.Checkpoint) {
		t.Helper()
		ref, err := (recovery.SubjectKey{Kind: recovery.SubjectDestination, ID: installation, Destination: target}).Ref()
		must(t, err)
		event, err := recovery.SignCheckpoint(base, installation, 1, recovery.DestinationMoved, ref, now, sign)
		must(t, err)
		intent, err := recovery.SignHandover(recovery.Handover{Installation: installation, Source: source, Destination: target,
			Attempt: work.ID{byte(event.Sequence + 40)}, Sequence: base.Sequence, HeadDigest: base.Digest,
			CredentialGeneration: event.Sequence}, sign)
		must(t, err)
		return intent, event
	}
	ab, toB := move(base, a, b)
	ba, toA := move(toB.Head, b, a)
	ac, toC := move(toA.Head, a, c)
	cd, _ := move(toC.Head, c, d)
	publish := func(entries ...recovery.Checkpoint) recoveryBucket {
		t.Helper()
		last := entries[len(entries)-1].Head
		bucket := recoveryBucket{replica: replica{}}
		_, err := recovery.Replicate(t.Context(), bucket, installation, recovery.Head{}, last, entries, key)
		must(t, err)
		return bucket
	}
	stores := map[work.Digest]recoveryBucket{a: publish(first, toB, toA), b: publish(first, toB),
		c: publish(first, toB, toA, toC), d: publish(first, toB, toA, toC)}
	lookup := func(destination work.Digest) (recovery.HandoverReplica, error) {
		if store, ok := stores[destination]; ok {
			return store, nil
		}
		return nil, errors.New("storage unavailable")
	}
	putIntent := func(destination work.Digest, intents ...recovery.Handover) {
		bucket := stores[destination]
		bucket.intents = intents
		stores[destination] = bucket
	}
	assertTrail := func(start, fallback, final work.Digest, last recovery.Head) {
		t.Helper()
		trail, err := recovery.FollowHandovers(t.Context(), lookup, start, fallback, installation, base, key, nil)
		must(t, err)
		if trail.Final != final || trail.Head != last || base.Sequence+uint64(len(trail.Entries)) != last.Sequence {
			t.Fatalf("unexpected authenticated trail: %+v", trail)
		}
	}

	putIntent(a, ab)
	putIntent(b, ba)
	assertTrail(a, work.Digest{}, a, toA.Head)
	savedB := stores[b]
	delete(stores, b)
	t.Run("ReturnToSourceAfterDeletingIntermediate", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			backup recovery.Head
		}{
			{"FromBackupBeforeMoves", first.Head},
			{"FromBackupAfterReturn", toA.Head},
		} {
			t.Run(tc.name, func(t *testing.T) {
				trail, err := recovery.FollowHandovers(t.Context(), lookup, a, work.Digest{}, installation, tc.backup, key, nil)
				must(t, err)
				if trail.Final != a || trail.Head != toA.Head || len(trail.Entries) != int(toA.Sequence-tc.backup.Sequence) {
					t.Fatalf("recovery from head %d: %+v", tc.backup.Sequence, trail)
				}
			})
		}
	})
	stores[b] = savedB

	putIntent(a, ab, ac)
	putIntent(c, cd)
	assertTrail(a, work.Digest{}, c, toC.Head)
	assertTrail(d, work.Digest{}, d, toC.Head)

	delete(stores, a)
	assertTrail(a, c, c, toC.Head)
	_, err = recovery.FollowHandovers(t.Context(), lookup, a, d, installation, base, key, nil)
	requireError(t, err, recovery.ErrCheckpoint)
	delete(stores, d)
	_, err = recovery.FollowHandovers(t.Context(), lookup, c, work.Digest{}, installation, base, key, nil)
	requireError(t, err, recovery.ErrCheckpoint)
}

func TestRejectInvalidCheckpointHandoverIntents(t *testing.T) {
	key, sign := newSigningKey(t)
	valid, err := recovery.SignHandover(recovery.Handover{Installation: installation, Attempt: work.ID{1},
		Source:      recovery.DestinationID("https://old.example.test", "checkpoints"),
		Destination: recovery.DestinationID("https://new.example.test", "checkpoints"), CredentialGeneration: 2}, sign)
	must(t, err)
	for _, tc := range []struct {
		name   string
		change func(*recovery.Handover)
	}{
		{"zero source", func(h *recovery.Handover) { h.Source = work.Digest{} }},
		{"zero destination", func(h *recovery.Handover) { h.Destination = work.Digest{} }},
		{"same destination", func(h *recovery.Handover) { h.Destination = h.Source }},
		{"zero generation", func(h *recovery.Handover) { h.CredentialGeneration = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := valid
			tc.change(&intent)
			_, err := recovery.SignHandover(intent, func([]byte) ([]byte, error) {
				t.Error("invalid intent reached the signing key")
				return nil, recovery.ErrCheckpoint
			})
			requireError(t, err, recovery.ErrCheckpoint)
			if intent.Verify(installation, intent.Source, key) {
				t.Fatal("restore accepted the invalid intent")
			}
		})
	}
}

func TestHandoverSignatureCannotBeReusedAtDifferentSource(t *testing.T) {
	key, sign := newSigningKey(t)
	intent, err := recovery.SignHandover(recovery.Handover{
		Installation: installation, Attempt: work.ID{1},
		Source: work.Digest{1}, Destination: work.Digest{2}, CredentialGeneration: 2,
	}, sign)
	must(t, err)
	if !intent.Verify(installation, intent.Source, key) {
		t.Fatal("original signature failed")
	}
	if intent.Verify(installation, work.Digest{3}, key) {
		t.Fatal("intact signature was reused from a different source bucket")
	}
}

type checkpointHandoverFixture struct {
	key                      ed25519.PublicKey
	sign                     func([]byte) ([]byte, error)
	first, revocation, moved recovery.Checkpoint
	intent                   recovery.Handover
}

func newCheckpointHandoverFixture(t *testing.T) checkpointHandoverFixture {
	t.Helper()
	key, sign := newSigningKey(t)
	first, err := recovery.SignCheckpoint(recovery.Head{}, installation, 1, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+installation.String()), now, sign)
	must(t, err)
	revocation, err := recovery.SignCheckpoint(first.Head, installation, 1, recovery.SessionRevoked,
		recovery.SubjectRef("user/"+operator.String()+"/session/"+installation.String()), now, sign)
	must(t, err)
	a, b := work.Digest{1}, work.Digest{2}
	subject, err := (recovery.SubjectKey{Kind: recovery.SubjectDestination, ID: installation, Destination: b}).Ref()
	must(t, err)
	moved, err := recovery.SignCheckpoint(revocation.Head, installation, 1, recovery.DestinationMoved, subject, now, sign)
	must(t, err)
	intent, err := recovery.SignHandover(recovery.Handover{Installation: installation, Attempt: work.ID{1}, Source: a, Destination: b,
		CredentialGeneration: 2, Sequence: revocation.Sequence, HeadDigest: revocation.Digest}, sign)
	must(t, err)
	return checkpointHandoverFixture{key, sign, first, revocation, moved, intent}
}

func (f checkpointHandoverFixture) publish(t *testing.T, n uint64) recoveryBucket {
	t.Helper()
	entries := []recovery.Checkpoint{f.first, f.revocation, f.moved}
	remote := recoveryBucket{replica: replica{}}
	_, err := recovery.Replicate(t.Context(), remote, installation, recovery.Head{}, entries[n-1].Head, entries[:n], f.key)
	must(t, err)
	return remote
}

func (f checkpointHandoverFixture) readBackup(_ context.Context, after uint64) (recovery.CheckpointBatch, error) {
	// One entry per page to exercise authentication across page boundaries.
	entries := []recovery.Checkpoint{f.first, f.revocation, f.moved}
	return recovery.CheckpointBatch{Entries: entries[after : after+1], Key: f.key}, nil
}

func TestRecoverCheckpointMoveAfterHostLoss(t *testing.T) {
	f := newCheckpointHandoverFixture(t)
	a, b := f.intent.Source, f.intent.Destination
	for _, tc := range []struct {
		name                       string
		start, wantDestination     work.Digest
		saved, published, wantHead recovery.Head
	}{
		{"BeforeCommit", a, a, f.first.Head, f.revocation.Head, f.revocation.Head},
		{"AfterCommitBeforePublish", a, a, f.first.Head, f.revocation.Head, f.revocation.Head},
		{"AfterPublish", a, b, f.first.Head, f.moved.Head, f.moved.Head},
		{"BackupBetweenCommitAndPublish", b, b, f.moved.Head, f.revocation.Head, f.moved.Head},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := f.publish(t, f.revocation.Sequence)
			old.intents = []recovery.Handover{f.intent}
			next := f.publish(t, tc.published.Sequence)
			stores := map[work.Digest]recoveryBucket{a: old, b: next}
			lookup := func(id work.Digest) (recovery.HandoverReplica, error) { return stores[id], nil }
			trail, err := recovery.FollowHandovers(t.Context(), lookup, tc.start, work.Digest{}, installation, tc.saved, f.key, f.readBackup)
			must(t, err)
			if trail.Final != tc.wantDestination || trail.Head != tc.wantHead ||
				len(trail.Entries) != int(tc.wantHead.Sequence-tc.saved.Sequence) {
				t.Fatalf("wrong destination or replay head: %+v", trail)
			}
			if tc.saved == f.first.Head && trail.Entries[0].Head != f.revocation.Head {
				t.Fatalf("replay would omit the revocation copied in step three: %+v", trail.Entries)
			}
			if tc.start == b {
				suffix, err := recovery.ReadSuffix(t.Context(), next, installation, f.revocation.Head, f.moved.Head, f.key)
				must(t, err)
				if len(suffix) != 1 || suffix[0].Kind != recovery.DestinationMoved {
					t.Fatalf("published repair: %+v", suffix)
				}
			}
		})
	}
}

func TestCheckpointRepairRejectsDivergenceAndDoesNotWriteFallback(t *testing.T) {
	f := newCheckpointHandoverFixture(t)
	a, b := f.intent.Source, f.intent.Destination
	other, err := recovery.SignCheckpoint(recovery.Head{}, installation, f.first.Generation, f.first.Kind, f.first.Subject,
		f.first.At.Add(time.Second), f.sign)
	must(t, err)
	otherBody, err := json.Marshal(other)
	must(t, err)
	for _, tc := range []struct {
		name     string
		remote   recoveryBucket
		fallback bool
	}{
		{"Gap", recoveryBucket{replica: replica{f.revocation.Sequence: f.publish(t, f.revocation.Sequence).replica[f.revocation.Sequence]}}, false},
		{"DifferentHistory", recoveryBucket{replica: replica{f.first.Sequence: otherBody}}, false},
		{"Fallback", f.publish(t, f.revocation.Sequence), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initialContents := maps.Clone(tc.remote.replica)
			lookup := func(id work.Digest) (recovery.HandoverReplica, error) {
				if tc.fallback && id == a {
					return nil, errors.New("backup location missing")
				}
				return tc.remote, nil
			}
			_, err := recovery.FollowHandovers(t.Context(), lookup, a, b, installation, f.moved.Head, f.key, f.readBackup)
			requireError(t, err, recovery.ErrCheckpoint)
			if !maps.EqualFunc(tc.remote.replica, initialContents, bytes.Equal) {
				t.Fatal("a damaged prefix or fallback location was written")
			}
		})
	}
}
