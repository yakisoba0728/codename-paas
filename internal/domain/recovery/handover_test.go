package recovery_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
)

type recoveryBucket struct {
	replica
	end     uint64
	intents []recovery.Handover
}

func (r recoveryBucket) CheckpointEnd(context.Context) (uint64, error) { return r.end, nil }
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
		bucket := recoveryBucket{replica: replica{}, end: last.Sequence}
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
		trail, err := recovery.FollowHandovers(t.Context(), lookup, start, fallback, installation, base, key)
		must(t, err)
		if trail.Final != final || trail.Head != last || base.Sequence+uint64(len(trail.Entries)) != last.Sequence {
			t.Fatalf("unexpected authenticated trail: %+v", trail)
		}
	}

	putIntent(a, ab)
	putIntent(b, ba)
	assertTrail(a, work.Digest{}, a, toA.Head)
	putIntent(a, ab, ac)
	putIntent(c, cd)
	assertTrail(a, work.Digest{}, c, toC.Head)
	assertTrail(d, work.Digest{}, d, toC.Head)

	delete(stores, a)
	assertTrail(a, c, c, toC.Head)
	_, err = recovery.FollowHandovers(t.Context(), lookup, a, d, installation, base, key)
	requireError(t, err, recovery.ErrCheckpoint)
	delete(stores, d)
	_, err = recovery.FollowHandovers(t.Context(), lookup, c, work.Digest{}, installation, base, key)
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
