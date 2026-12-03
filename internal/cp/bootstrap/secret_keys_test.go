//go:build unix

package bootstrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
)

func TestSecretRecipientFileMutations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "recipients")
	pub, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	master.Destroy()
	valid := marshalKeyTest(t, map[string]string{"runtime": pub})
	if _, err := readPublicRecipients(path); err == nil {
		t.Fatal("missing file was accepted")
	}
	writeKeyTest(t, path, valid, 0o400)
	keys, err := readPublicRecipients(path)
	requireKeyTest(t, err)
	if len(keys.ActiveKeyIDs()) != 1 {
		t.Fatal("recipient was not loaded")
	}
	info, err := os.Stat(path)
	requireKeyTest(t, err)
	stat := *info.Sys().(*syscall.Stat_t)
	stat.Uid ^= 1
	if validSecretKeyFile(keyFileInfo{info, &stat}, 32<<10) {
		t.Fatal("file owned by another UID accepted")
	}
	alias := filepath.Join(dir, "alias")
	requireKeyTest(t, os.Symlink(path, alias))
	if _, err := readPublicRecipients(alias); err == nil {
		t.Fatal("symbolic link accepted")
	}
	requireKeyTest(t, os.Remove(alias))
	requireKeyTest(t, os.Link(path, alias))
	if _, err := readPublicRecipients(path); err == nil {
		t.Fatal("hard-linked file accepted")
	}
	requireKeyTest(t, os.Remove(alias))
	for _, mode := range []os.FileMode{0o000, 0o440, 0o600, 0o444} {
		requireKeyTest(t, os.Chmod(path, mode))
		if _, err := readPublicRecipients(path); err == nil {
			t.Fatalf("mode %04o accepted", mode)
		}
	}
	for _, invalid := range [][]byte{
		[]byte(`{}`), []byte(`{"runtime":42}`), []byte(`{"runtime":"bad"}`),
		[]byte(`{"runtime":"` + pub + `","runtime":"` + pub + `"}`),
		marshalKeyTest(t, map[string]string{"invalid-purpose": pub}),
	} {
		writeKeyTest(t, path, invalid, 0o400)
		if _, err := readPublicRecipients(path); err == nil {
			t.Fatal("invalid recipient document accepted")
		}
	}
}

type keyFileInfo struct {
	os.FileInfo
	stat *syscall.Stat_t
}

func (f keyFileInfo) Sys() any { return f.stat }

func TestProviderRecipientMustMatchActiveKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider-recipients")
	t.Setenv("CODENAME_PROVIDER_MATERIAL_SOCKET", filepath.Join(t.TempDir(), "provider.sock"))
	t.Setenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID", "1")
	t.Setenv("CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE", path)
	active, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	private.Destroy()
	other, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	private.Destroy()
	mainKeys, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"connector": active})
	requireKeyTest(t, err)
	for _, test := range []struct {
		key   string
		mode  os.FileMode
		valid bool
	}{
		{active, 0o400, true},
		{active, 0o440, false},
		{other, 0o400, false},
	} {
		writeKeyTest(t, path, marshalKeyTest(t, map[string]string{"connector": test.key}), test.mode)
		config, err := configuredProviderMaterial(nil, ports.ID{}, mainKeys)
		if (config != nil && err == nil) != test.valid {
			t.Fatal("unexpected provider key validation result")
		}
	}
}

func TestRolesRefuseMissingSecretKeyFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(recipientsFile, filepath.Join(dir, "recipients"))
	t.Setenv(secretMasterFile, filepath.Join(dir, "master"))
	t.Setenv(wrappedKeysFile, filepath.Join(dir, "manifest"))
	if err := (apiEnvironment{}).serve(t.Context(), &bytes.Buffer{}); !errors.Is(err, errSecretKeyConfiguration) {
		t.Fatal("API served without its recipient file")
	}
	for _, socket := range []string{"", filepath.Join(dir, "backup.sock")} {
		t.Setenv(backupExecutorSocket, socket)
		var output bytes.Buffer
		if code := runWorkerRole(t.Context(), &output); code != 1 ||
			output.String() != "worker secret key configuration is missing or invalid\n" {
			t.Fatal("worker started without its key files")
		}
	}
}

func TestWorkerKeyManifestMutations(t *testing.T) {
	dir := t.TempDir()
	masterPath, listPath := filepath.Join(dir, "master"), filepath.Join(dir, "manifest")
	t.Setenv(secretMasterFile, masterPath)
	t.Setenv(wrappedKeysFile, listPath)
	public, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer master.Destroy()
	if _, err := readWorkerSecretKeys(); err == nil {
		t.Fatal("missing master was accepted")
	}
	requireKeyTest(t, master.Reveal(func(value []byte) error { return os.WriteFile(masterPath, value, 0o400) }))
	if _, err := readWorkerSecretKeys(); err == nil {
		t.Fatal("missing manifest was accepted")
	}
	old := entryKeyTest(t, public, false)
	active := entryKeyTest(t, public, true)
	entries := []secrets.WrappedStorageKey{old, active}
	valid := marshalKeyTest(t, entries)
	writeKeyTest(t, listPath, valid, 0o400)
	worker, err := readWorkerSecretKeys()
	requireKeyTest(t, err)
	if worker.ActiveKeyIDs()["registry-pull"] != active.KeyID {
		t.Fatal("worker selected a retired key as active")
	}
	requireKeyTest(t, os.Chmod(masterPath, 0o600))
	if _, err := readWorkerSecretKeys(); err == nil {
		t.Fatal("writable master key accepted")
	}
	requireKeyTest(t, os.Chmod(masterPath, 0o400))
	for _, mutated := range [][]byte{
		bytes.Replace(valid, []byte(`"active":true`), []byte(`"active":true,"active":true`), 1),
		bytes.Replace(valid, []byte(`"active":true`), []byte(`"active":true,"unknown":false`), 1),
	} {
		writeKeyTest(t, listPath, mutated, 0o400)
		if _, err := readWorkerSecretKeys(); err == nil {
			t.Fatal("worker accepted a duplicate or unknown manifest field")
		}
	}
	for _, invalid := range [][]secrets.WrappedStorageKey{
		{old}, {active, active}, {active, entryKeyTest(t, public, true)},
		{{Purpose: "build", KeyID: active.KeyID, Wrapped: active.Wrapped, Active: true}},
		{{Purpose: "registry-pull", KeyID: old.KeyID, Wrapped: active.Wrapped, Active: true}},
	} {
		writeKeyTest(t, listPath, marshalKeyTest(t, invalid), 0o400)
		if _, err := readWorkerSecretKeys(); err == nil {
			t.Fatal("invalid worker key manifest accepted")
		}
	}
	writeKeyTest(t, listPath, marshalKeyTest(t, entries), 0o600)
	if _, err := readWorkerSecretKeys(); err == nil {
		t.Fatal("writable worker key manifest accepted")
	}
}

func entryKeyTest(t *testing.T, master string, active bool) secrets.WrappedStorageKey {
	t.Helper()
	purpose := ports.SecretPurpose("registry-pull")
	pub, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	requireKeyTest(t, err)
	id, err := secrets.StorageKeyID(pub)
	requireKeyTest(t, err)
	return secrets.WrappedStorageKey{Purpose: purpose, KeyID: id, Wrapped: wrapped, Active: active}
}

func marshalKeyTest(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	requireKeyTest(t, err)
	return data
}

func writeKeyTest(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	requireKeyTest(t, os.WriteFile(path, data, mode))
}

func requireKeyTest(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
