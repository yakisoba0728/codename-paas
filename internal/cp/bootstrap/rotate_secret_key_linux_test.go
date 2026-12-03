package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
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
	if err := f.WithLock(func() error { return f.rotate(t.Context(), purpose, offline) }); !errors.Is(err, cpipc.ErrUnavailable) {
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
	requireKeyTest(t, f.WithLock(func() error { return f.rotate(t.Context(), purpose, read) }))
	requireKeyTest(t, f.Check())
	if got := readFixtureFingerprint(t, f.Recipients); got != newID {
		t.Fatal("retry generated a replacement instead of completing the staged rotation")
	}
	requireKeyTest(t, f.confirm(t.Context(), read, purpose, newID, old))
	requireKeyTest(t, f.WithLock(func() error { return f.rotate(t.Context(), purpose, read) }))
	keys, _, _, err := f.readWorker()
	requireKeyTest(t, err)
	retired := keys.KeyIDs()[purpose].Retired
	if len(retired) != 2 || !slices.Contains(retired, newID) || !slices.Contains(retired, old) {
		t.Fatal("second rotation lost an earlier retired identity")
	}
	requireKeyTest(t, keys.WithRegistryPull(intent.Plan.Scope, intent.Version, ciphertext, func(value secretvalue.Value) error {
		return value.Reveal(func(raw []byte) error {
			if !bytes.Equal(raw, []byte("rotation fixture")) {
				return errors.New("restarted worker opened the wrong value")
			}
			return nil
		})
	}))
}

func sealRotationFixture(t *testing.T, f SecretKeyFiles) (ports.SecretStageIntent, ports.StorageCiphertext) {
	t.Helper()
	data, err := readSecretKeyFile(f.Recipients, f.APIUID, recipientKeyLimit)
	requireKeyTest(t, err)
	recipients, err := ParseSecretRecipients(data)
	requireKeyTest(t, err)
	keys, err := secrets.NewPublicKeyring(recipients)
	requireKeyTest(t, err)
	intent := ports.SecretStageIntent{
		Plan:    ports.ChangePlan{Scope: model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}},
		Version: ports.SecretVersionRef{Purpose: "registry-pull", SecretID: work.ID{3}, VersionID: work.ID{4}},
	}
	value := secretvalue.New([]byte("rotation fixture"))
	defer value.Destroy()
	mac := secretvalue.New(make([]byte, 32))
	defer mac.Destroy()
	sealed, err := secrets.SealApprovedVersionStage(keys, mac, intent, value)
	requireKeyTest(t, err)
	return intent, sealed.Payload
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
