package bootstrap

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRootKeyFilesInitializeBackupAndRestore(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root key file fixture")
	}
	dir := t.TempDir()
	f, kit := secretKeyFilesIn(dir, 21002, 21001), filepath.Join(dir, "recovery-kit.age")
	requireKeyTest(t, f.initialize(kit))
	keys, entries, _, err := f.readWorker()
	requireKeyTest(t, err)
	if len(entries) != len(ports.SecretPurposes()) || len(keys.ActiveRecipients()) != len(entries) {
		t.Fatal("initialization did not give every purpose one active key")
	}
	installed := readKeyFilesTest(t, f)
	requireKeyTest(t, f.initialize(kit))
	if again := readKeyFilesTest(t, f); !bytes.Equal(again.Wrapped, installed.Wrapped) || !bytes.Equal(again.Recipients, installed.Recipients) {
		t.Fatal("repeated initialization replaced complete key files")
	}

	const added ports.SecretPurpose = "tailnet-join"
	kept := keys.ActiveRecipients()
	delete(kept, added)
	manifest, err := MarshalSecretKeyManifest(slices.DeleteFunc(entries, func(e secrets.WrappedStorageKey) bool { return e.Purpose == added }))
	requireKeyTest(t, err)
	requireKeyTest(t, publishSecretKeyFile(f.Manifest, f.WorkerUID, manifest, manifestKeyLimit))
	requireKeyTest(t, publishSecretKeyFile(f.Recipients, f.APIUID, marshalKeyTest(t, kept), recipientKeyLimit))
	requireKeyTest(t, f.initialize(kit))
	grown, _, _, err := f.readWorker()
	requireKeyTest(t, err)
	active := grown.ActiveRecipients()
	if active[added] == "" || active[added] == keys.ActiveRecipients()[added] {
		t.Fatal("initialization did not give a later purpose a new key")
	}
	delete(active, added)
	if !maps.Equal(active, kept) {
		t.Fatal("adding a purpose replaced the other purposes' keys")
	}

	saved, err := f.backupKeys(t.Context())
	requireKeyTest(t, err)
	master, err := readSecretKeyFile(kit, 0, masterKeyLimit)
	requireKeyTest(t, err)
	if current := readKeyFilesTest(t, f); !bytes.Equal(saved.Wrapped, current.Wrapped) || !bytes.Equal(saved.Recipients, current.Recipients) ||
		bytes.Contains(saved.Wrapped, bytes.TrimSpace(master)) || bytes.Contains(saved.Recipients, bytes.TrimSpace(master)) {
		t.Fatal("backup did not carry exactly the wrapped keys and recipients")
	}
	target := secretKeyFilesIn(t.TempDir(), f.APIUID, f.WorkerUID)
	requireKeyTest(t, target.restoreKeys(t.Context(), kit, saved))
	requireKeyTest(t, target.Check())
	restored, _, _, err := target.readWorker()
	requireKeyTest(t, err)
	if !maps.Equal(restored.ActiveKeyIDs(), grown.ActiveKeyIDs()) {
		t.Fatal("restored key files hold other keys")
	}
	if err := target.restoreKeys(t.Context(), kit, saved); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("restore replaced existing key files: %v", err)
	}
	swapped := grown.ActiveRecipients()
	swapped["runtime"], swapped["build"] = swapped["build"], swapped["runtime"]
	other := secretKeyFilesIn(t.TempDir(), f.APIUID, f.WorkerUID)
	if err := other.restoreKeys(t.Context(), kit, backup.KeyFiles{Wrapped: saved.Wrapped, Recipients: marshalKeyTest(t, swapped)}); !errors.Is(err, errcode.BACKUP001) ||
		!absent(other.Master, other.Manifest, other.Recipients) {
		t.Fatalf("restore accepted recipients that the wrapped keys do not open: %v", err)
	}
	partial := secretKeyFilesIn(t.TempDir(), f.APIUID, f.WorkerUID)
	requireKeyTest(t, publishSecretKeyFile(partial.Master, partial.WorkerUID, master, masterKeyLimit))
	if err := partial.initialize(filepath.Join(filepath.Dir(partial.Master), "recovery-kit.age")); !errors.Is(err, errSecretKeyConfiguration) ||
		!absent(partial.Manifest, partial.Recipients) {
		t.Fatalf("initialization completed a partial key set: %v", err)
	}
}

// readKeyFilesTest reads the installed files directly, apart from backupKeys.
func readKeyFilesTest(t *testing.T, f SecretKeyFiles) backup.KeyFiles {
	t.Helper()
	wrapped, err := os.ReadFile(f.Manifest)
	requireKeyTest(t, err)
	recipients, err := os.ReadFile(f.Recipients)
	requireKeyTest(t, err)
	return backup.KeyFiles{Wrapped: wrapped, Recipients: recipients}
}
