package backup_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestBlueprintCheckpointVectors(t *testing.T) {
	var vectors struct {
		Seed         string `json:"private_seed_hex"`
		Installation work.ID
		Entries      []struct {
			Sequence   uint64
			Generation work.Generation
			Kind       recovery.EventKind
			Subject    recovery.SubjectRef `json:"subject_ref"`
			At         time.Time           `json:"occurred_at"`
			Previous   string              `json:"previous_digest"`
			Digest     string              `json:"sha256"`
			Signature  string              `json:"ed25519"`
		}
	}
	raw, err := os.ReadFile("testdata/checkpoint-preimages.json")
	must(t, err)
	must(t, json.Unmarshal(raw, &vectors))
	seed, err := hex.DecodeString(vectors.Seed)
	must(t, err)
	if len(seed) != ed25519.SeedSize || len(vectors.Entries) != 10 {
		t.Fatal("unexpected checkpoint vector dimensions")
	}
	key := ed25519.NewKeyFromSeed(seed)
	t.Cleanup(func() { clear(seed); clear(key) })
	sign := func(raw []byte) ([]byte, error) { return ed25519.Sign(key, raw), nil }
	var head recovery.Head
	var entries []recovery.Checkpoint
	for _, vector := range vectors.Entries {
		entry, err := recovery.SignCheckpoint(head, vectors.Installation, vector.Generation, vector.Kind, vector.Subject, vector.At, sign)
		must(t, err)
		if entry.Sequence != vector.Sequence || entry.Previous.String() != vector.Previous ||
			entry.Digest.String() != vector.Digest || hex.EncodeToString(entry.Signature) != vector.Signature {
			t.Fatalf("checkpoint vector differs at %s (%d)", vector.Kind, vector.Sequence)
		}
		head = entry.Head
		entries = append(entries, entry)
	}
	must(t, recovery.VerifyChain(vectors.Installation, recovery.Head{}, head, entries, key.Public().(ed25519.PublicKey)))
}
