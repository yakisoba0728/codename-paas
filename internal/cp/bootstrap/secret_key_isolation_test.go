//go:build unix

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// isolationFixture holds a worker manifest with a healthy registry-pull purpose
// next to a runtime purpose that each case breaks.
type isolationFixture struct {
	list, recipients string
	pull, runtime    secrets.WrappedStorageKey
	other            secrets.WrappedStorageKey
}

func newIsolationFixture(t *testing.T) isolationFixture {
	t.Helper()
	dir := t.TempDir()
	f := isolationFixture{list: filepath.Join(dir, "keys"), recipients: filepath.Join(dir, "recipients")}
	masterPath := filepath.Join(dir, "master")
	t.Setenv(secretMasterFile, masterPath)
	t.Setenv(wrappedKeysFile, f.list)
	masterPublic, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer master.Destroy()
	requireKeyTest(t, master.Reveal(func(raw []byte) error { return os.WriteFile(masterPath, raw, 0o400) }))
	var pullPublic, runtimePublic string
	pullPublic, f.pull = rotationKeyTest(t, masterPublic, "registry-pull")
	runtimePublic, f.runtime = rotationKeyTest(t, masterPublic, "runtime")
	_, f.other = rotationKeyTest(t, masterPublic, "runtime")
	writeKeyTest(t, f.recipients, marshalKeyTest(t, map[ports.SecretPurpose]string{"registry-pull": pullPublic, "runtime": runtimePublic}), 0o400)
	return f
}

func (f isolationFixture) manifest(t *testing.T, runtime any) []byte {
	t.Helper()
	return marshalKeyTest(t, map[string]any{"registry-pull": []secrets.WrappedStorageKey{f.pull}, "runtime": runtime})
}

func TestWorkerKeyErrorsStayInTheirPurpose(t *testing.T) {
	f := newIsolationFixture(t)
	valid := f.manifest(t, []secrets.WrappedStorageKey{f.runtime})
	wrongID := f.runtime
	wrongID.KeyID = f.other.KeyID
	for name, broken := range map[string][]byte{
		"not a list":      f.manifest(t, 17),
		"empty list":      f.manifest(t, []any{}),
		"unknown member":  f.manifest(t, []map[string]any{{"key_id": f.runtime.KeyID, "wrapped": f.runtime.Wrapped, "state": "active", "note": "x"}}),
		"another purpose": f.manifest(t, []secrets.WrappedStorageKey{f.pull}),
		"two active keys": f.manifest(t, []secrets.WrappedStorageKey{f.runtime, f.other}),
		"wrong key ID":    f.manifest(t, []secrets.WrappedStorageKey{wrongID}),
	} {
		t.Run(name, func(t *testing.T) {
			writeKeyTest(t, f.list, broken, 0o400)
			cold := &workerSecretKeys{}
			ids, err := cold.reload(t.Context())
			requireKeyTest(t, err)
			f.checkOnlyRuntimeRefused(t, cold, ids)

			warm := &workerSecretKeys{}
			writeKeyTest(t, f.list, valid, 0o400)
			_, err = warm.reload(t.Context())
			requireKeyTest(t, err)
			writeKeyTest(t, f.list, broken, 0o400)
			ids, err = warm.reload(t.Context())
			requireKeyTest(t, err)
			f.checkOnlyRuntimeRefused(t, warm, ids)
		})
	}
	// A file that cannot be read as a whole keeps the keyring the worker already uses.
	worker := &workerSecretKeys{}
	writeKeyTest(t, f.list, valid, 0o400)
	_, err := worker.reload(t.Context())
	requireKeyTest(t, err)
	loaded := worker.current.Load()
	writeKeyTest(t, f.list, []byte("not json"), 0o400)
	if _, err := worker.reload(t.Context()); err == nil || worker.current.Load() != loaded {
		t.Fatal("unreadable key file replaced the worker keyring")
	}
}

// checkOnlyRuntimeRefused checks that the worker refuses only the broken
// purpose, and that the API still seals the other purpose for the worker to open.
func (f isolationFixture) checkOnlyRuntimeRefused(t *testing.T, worker *workerSecretKeys, ids map[ports.SecretPurpose]ports.SecretKeyIDs) {
	t.Helper()
	reported, err := worker.ids(t.Context())
	requireKeyTest(t, err)
	if _, loaded := ids["runtime"]; loaded || ids["registry-pull"].Active != f.pull.KeyID || len(reported) != len(ids) {
		t.Fatalf("worker adopted %v and reports %v", ids, reported)
	}
	agreement := recipientAgreement{clock: clock.Real{},
		read: func() (*secrets.StorageKeyring, error) { return readPublicRecipients(f.recipients, true) },
		worker: func(ctx context.Context, _ map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			return worker.ids(ctx)
		}}
	assertRecipient(t, &agreement, "runtime", recipientMismatch, errcode.PLATFORM002)
	keys, state, err := agreement.forPurpose(t.Context(), "registry-pull")
	if err != nil || state != recipientActive {
		t.Fatalf("healthy purpose was refused: %s, %v", state, err)
	}
	intent, ciphertext := sealPullTest(t, keys)
	openPullTest(t, worker.current.Load(), intent, ciphertext)
}

func TestWorkerReloadKeepsKeysWhenHistoryIsNotStored(t *testing.T) {
	f := newIsolationFixture(t)
	writeKeyTest(t, f.list, f.manifest(t, []secrets.WrappedStorageKey{f.runtime}), 0o400)
	worker := &workerSecretKeys{}
	_, err := worker.reload(t.Context())
	requireKeyTest(t, err)
	loaded := worker.current.Load()
	retired, next := f.runtime, f.other
	retired.State = secrets.StorageKeyRetired
	writeKeyTest(t, f.list, f.manifest(t, []secrets.WrappedStorageKey{retired, next}), 0o400)
	worker.record = func(context.Context, map[ports.SecretPurpose]ports.SecretKeyIDs) ([]ports.SecretPurpose, error) {
		return nil, errors.New("history unavailable")
	}
	if _, err := worker.reload(t.Context()); err == nil || worker.current.Load() != loaded {
		t.Fatal("worker adopted keys whose history was not stored")
	}
	worker.record = func(context.Context, map[ports.SecretPurpose]ports.SecretKeyIDs) ([]ports.SecretPurpose, error) {
		return []ports.SecretPurpose{"runtime"}, nil
	}
	ids, err := worker.reload(t.Context())
	requireKeyTest(t, err)
	f.checkOnlyRuntimeRefused(t, worker, ids)
	worker.record = nil
	ids, err = worker.reload(t.Context())
	requireKeyTest(t, err)
	if ids["runtime"].Active != next.KeyID {
		t.Fatal("worker did not adopt the purpose once its history was stored")
	}
}

func sealPullTest(t *testing.T, keys *secrets.StorageKeyring) (ports.SecretStageIntent, ports.StorageCiphertext) {
	t.Helper()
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

func openPullTest(t *testing.T, keys *secrets.StorageKeyring, intent ports.SecretStageIntent, ciphertext ports.StorageCiphertext) {
	t.Helper()
	requireKeyTest(t, keys.WithRegistryPull(intent.Plan.Scope, intent.Version, ciphertext, func(value secretvalue.Value) error {
		return value.Reveal(func(raw []byte) error {
			if !bytes.Equal(raw, []byte("rotation fixture")) {
				return errors.New("worker opened the wrong value")
			}
			return nil
		})
	}))
}
