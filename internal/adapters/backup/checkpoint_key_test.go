package backup_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestCheckpointBackupKeyBinding(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	secret := secretvalue.New([]byte(identity.String()))
	t.Cleanup(secret.Destroy)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := private.Seed()
	t.Cleanup(func() { clear(private); clear(seed) })
	ref := ports.BackupCheckpointKey{Installation: work.ID{1}, Generation: 9, Public: public}
	wrapped, err := backup.WrapCheckpointKey(ref, seed, identity.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wrapped, seed) {
		t.Fatal("checkpoint archive exposed the raw seed")
	}
	opened, err := backup.OpenCheckpointKey(wrapped, secret, ref)
	defer clear(opened)
	if err != nil || !bytes.Equal(seed, opened) {
		t.Fatal("archived seed could not be recovered")
	}
	for _, other := range []ports.BackupCheckpointKey{
		{Installation: work.ID{2}, Generation: ref.Generation, Public: public},
		{Installation: ref.Installation, Generation: 10, Public: public},
		{Installation: ref.Installation, Generation: ref.Generation, Public: make(ed25519.PublicKey, ed25519.PublicKeySize)},
	} {
		if _, err := backup.OpenCheckpointKey(wrapped, secret, other); !errors.Is(err, backup.ErrIntegrity) {
			t.Fatal("archive opened with mismatched checkpoint authority")
		}
	}
	wrapped[len(wrapped)-1] ^= 1
	if _, err := backup.OpenCheckpointKey(wrapped, secret, ref); !errors.Is(err, backup.ErrIntegrity) {
		t.Fatal("archive opened with a corrupted key member")
	}
}
