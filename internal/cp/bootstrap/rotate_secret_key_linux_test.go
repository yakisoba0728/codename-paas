package bootstrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func TestRootRotationResumesAfterWorkerFailure(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root rotation fixture")
	}
	f := newRootRotationFixture(t)
	old := readFixtureFingerprint(t, f.Recipients)
	intent, ciphertext := sealRotationFixture(t, f)
	const purpose ports.SecretPurpose = "registry-pull"
	offline := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return nil, cpipc.ErrUnavailable
	}
	if err := rotateFixture(t.Context(), f, purpose, false, offline); !errors.Is(err, cpipc.ErrUnavailable) {
		t.Fatalf("offline rotation returned %v", err)
	}
	if got := readFixtureFingerprint(t, f.Recipients); got != old {
		t.Fatal("recipient was published before the worker acknowledged the new key")
	}
	staged, _, _, err := f.readWorker()
	requireKeyTest(t, err)
	newID := staged.ActiveKeyIDs()[purpose]
	if newID == old || !slices.Contains(staged.KeyIDs()[purpose].Retired, old) {
		t.Fatal("staged manifest did not preserve the old identity")
	}
	read := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		keys, _, _, err := f.readWorker()
		if err != nil {
			return nil, err
		}
		return keys.KeyIDs(), nil
	}
	if err := rotateFixture(t.Context(), f, purpose, true, read); !errors.Is(err, errSecretKeyConfiguration) {
		t.Fatalf("ordinary pending rotation resumed as compromised: %v", err)
	}
	requireKeyTest(t, rotateFixture(t.Context(), f, purpose, false, read))
	requireKeyTest(t, f.Check())
	if got := readFixtureFingerprint(t, f.Recipients); got != newID {
		t.Fatal("retry generated a replacement instead of completing the staged rotation")
	}
	requireKeyTest(t, f.confirm(t.Context(), read, purpose, newID, old))
	unmarked := func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		ids, err := read(ctx)
		for purpose, id := range ids {
			id.Compromised = nil
			ids[purpose] = id
		}
		return ids, err
	}
	if err := rotateFixture(t.Context(), f, purpose, true, unmarked); !errors.Is(err, cpipc.ErrDenied) ||
		readFixtureFingerprint(t, f.Recipients) != newID {
		t.Fatalf("compromised rotation published without the worker's compromised mark: %v", err)
	}
	requireKeyTest(t, rotateFixture(t.Context(), f, purpose, true, read))
	keys, _, _, err := f.readWorker()
	requireKeyTest(t, err)
	retired := keys.KeyIDs()[purpose].Retired
	if len(retired) != 2 || !slices.Contains(retired, newID) || !slices.Contains(retired, old) ||
		!slices.Equal(keys.KeyIDs()[purpose].Compromised, []string{newID}) {
		t.Fatal("second rotation lost an earlier retired identity")
	}
	openPullTest(t, keys, intent, ciphertext)
}

func rotateFixture(ctx context.Context, files SecretKeyFiles, purpose ports.SecretPurpose, compromised bool, read cpipc.SecretKeyReader) error {
	return files.WithLock(func() error {
		_, _, err := files.rotate(ctx, purpose, compromised, read)
		return err
	})
}

func sealRotationFixture(t *testing.T, f SecretKeyFiles) (ports.SecretStageIntent, ports.StorageCiphertext) {
	t.Helper()
	data, err := readSecretKeyFile(f.Recipients, f.APIUID, recipientKeyLimit)
	requireKeyTest(t, err)
	recipients, err := ParseSecretRecipients(data)
	requireKeyTest(t, err)
	keys, err := secrets.NewPublicKeyring(recipients)
	requireKeyTest(t, err)
	return sealPullTest(t, keys)
}

func newRootRotationFixture(t *testing.T) SecretKeyFiles {
	t.Helper()
	dir := t.TempDir()
	f := SecretKeyFiles{
		Master: filepath.Join(dir, "master.age"), Manifest: filepath.Join(dir, "keys.json"), Recipients: filepath.Join(dir, "recipients.json"),
		APIUID: 21002, WorkerUID: 21001,
	}
	masterPublic, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer master.Destroy()
	requireKeyTest(t, master.Reveal(func(raw []byte) error { return publishSecretKeyFile(f.Master, f.WorkerUID, raw, masterKeyLimit) }))
	pub, entry := rotationKeyTest(t, masterPublic, "registry-pull")
	manifest, err := MarshalSecretKeyManifest([]secrets.WrappedStorageKey{entry})
	requireKeyTest(t, err)
	requireKeyTest(t, publishSecretKeyFile(f.Manifest, f.WorkerUID, manifest, manifestKeyLimit))
	requireKeyTest(t, publishSecretKeyFile(f.Recipients, f.APIUID, marshalKeyTest(t, map[string]string{"registry-pull": pub}), recipientKeyLimit))
	return f
}

func readFixtureFingerprint(t *testing.T, path string) string {
	t.Helper()
	data, err := readSecretKeyFile(path, 21002, recipientKeyLimit)
	requireKeyTest(t, err)
	recipients, err := ParseSecretRecipients(data)
	requireKeyTest(t, err)
	return fingerprint(recipients["registry-pull"])
}
