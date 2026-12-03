//go:build unix

package bootstrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestSecretRecipientFileMutations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "recipients")
	pub, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	master.Destroy()
	valid := marshalKeyTest(t, map[string]string{"runtime": pub})
	if _, err := readPublicRecipients(path, false); err == nil {
		t.Fatal("missing file was accepted")
	}
	writeKeyTest(t, path, valid, 0o400)
	keys, err := readPublicRecipients(path, false)
	requireKeyTest(t, err)
	if len(keys.ActiveKeyIDs()) != 1 {
		t.Fatal("recipient was not loaded")
	}
	info, err := os.Stat(path)
	requireKeyTest(t, err)
	stat := *info.Sys().(*syscall.Stat_t)
	stat.Uid ^= 1
	if validSecretKeyFile(keyFileInfo{info, &stat}, os.Geteuid()) {
		t.Fatal("file owned by another UID accepted")
	}
	alias := filepath.Join(dir, "alias")
	requireKeyTest(t, os.Symlink(path, alias))
	if _, err := readPublicRecipients(alias, false); err == nil {
		t.Fatal("symbolic link accepted")
	}
	requireKeyTest(t, os.Remove(alias))
	requireKeyTest(t, os.Link(path, alias))
	if _, err := readPublicRecipients(path, false); err == nil {
		t.Fatal("hard-linked file accepted")
	}
	requireKeyTest(t, os.Remove(alias))
	for _, mode := range []os.FileMode{0o000, 0o440, 0o600, 0o444} {
		requireKeyTest(t, os.Chmod(path, mode))
		if _, err := readPublicRecipients(path, false); err == nil {
			t.Fatalf("mode %04o accepted", mode)
		}
	}
	for _, invalid := range [][]byte{
		[]byte(`{}`), []byte(`{"runtime":42}`), []byte(`{"runtime":"bad"}`),
		[]byte(`{"runtime":"` + pub + `","runtime":"` + pub + `"}`),
		marshalKeyTest(t, map[string]string{"invalid-purpose": pub}),
	} {
		writeKeyTest(t, path, invalid, 0o400)
		if _, err := readPublicRecipients(path, false); err == nil {
			t.Fatal("invalid recipient document accepted")
		}
	}
}

type keyFileInfo struct {
	os.FileInfo
	stat *syscall.Stat_t
}

func (f keyFileInfo) Sys() any { return f.stat }

func TestRolesContinueWithMissingOrMalformedSecretKeys(t *testing.T) {
	for _, content := range []string{"", "invalid"} {
		dir := t.TempDir()
		recipientPath, masterPath, manifestPath := filepath.Join(dir, "recipients"), filepath.Join(dir, "master"), filepath.Join(dir, "manifest")
		t.Setenv(recipientsFile, recipientPath)
		t.Setenv(secretMasterFile, masterPath)
		t.Setenv(wrappedKeysFile, manifestPath)
		if content != "" {
			for _, path := range []string{recipientPath, masterPath, manifestPath} {
				writeKeyTest(t, path, []byte(content), 0o400)
			}
		}
		if err := (apiEnvironment{}).serve(t.Context(), &bytes.Buffer{}); errors.Is(err, errSecretKeyConfiguration) || errors.Is(err, errSecretKeyPermissions) {
			t.Error("API stopped before processing its database configuration")
		}
		agreement, _, err := configuredRecipientAgreement()
		requireKeyTest(t, err)
		store := &retiredSealStore{}
		value := secretvalue.New([]byte("fixture"))
		err = supplySealer(store, work.Digest{1}, agreement)(t.Context(), &sealerTestTx{}, ports.PlanRef{}, value)
		value.Destroy()
		if !errors.Is(err, errcode.PLATFORM002) || len(store.sealed.Payload.Data) != 0 {
			t.Errorf("secret write without usable recipients returned %v", err)
		}
		var output bytes.Buffer
		runWorkerRole(t.Context(), &output, filepath.Join(dir, "missing-server.json"))
		if output.String() != errProductConfig.Error()+"\n" {
			t.Error("worker stopped before processing its role configuration")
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
	old := entryKeyTest(t, public, secrets.StorageKeyRetired)
	active := entryKeyTest(t, public, secrets.StorageKeyActive)
	entries := []secrets.WrappedStorageKey{old, active}
	valid := marshalManifestTest(t, entries...)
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
		bytes.Replace(valid, []byte(`"state":"active"`), []byte(`"state":"active","state":"active"`), 1),
		bytes.Replace(valid, []byte(`"state":"active"`), []byte(`"state":"active","unknown":false`), 1),
		bytes.Replace(valid, []byte(`"state":"retired"`), []byte(`"state":null`), 1),
		bytes.Replace(valid, []byte(`"state":"retired"`), []byte(`"state":"revoked"`), 1),
		bytes.Replace(valid, []byte(`"state":"active"`), []byte(`"active":true`), 1),
	} {
		writeKeyTest(t, listPath, mutated, 0o400)
		if keys, err := readWorkerSecretKeys(); err == nil && len(keys.KeyIDs()) != 0 {
			t.Fatalf("worker accepted manifest %s", mutated)
		}
	}
	swapped := []secrets.WrappedStorageKey{old, active}
	swapped[0].KeyID, swapped[1].KeyID = active.KeyID, old.KeyID
	for _, invalid := range [][]secrets.WrappedStorageKey{
		{old}, {active, active}, {active, entryKeyTest(t, public, secrets.StorageKeyActive)}, swapped,
		{{Purpose: "build", KeyID: active.KeyID, Wrapped: active.Wrapped, State: secrets.StorageKeyActive}},
		{{Purpose: "registry-pull", KeyID: old.KeyID, Wrapped: active.Wrapped, State: secrets.StorageKeyActive}},
	} {
		writeKeyTest(t, listPath, marshalManifestTest(t, invalid...), 0o400)
		if keys, err := readWorkerSecretKeys(); err != nil || len(keys.KeyIDs()) != 0 {
			t.Fatalf("invalid purpose was loaded or failed the whole manifest: %v", err)
		}
	}
	writeKeyTest(t, listPath, valid, 0o600)
	if _, err := readWorkerSecretKeys(); err == nil {
		t.Fatal("writable worker key manifest accepted")
	}
}

func marshalManifestTest(t *testing.T, entries ...secrets.WrappedStorageKey) []byte {
	t.Helper()
	byPurpose := make(map[ports.SecretPurpose][]secrets.WrappedStorageKey)
	for _, entry := range entries {
		byPurpose[entry.Purpose] = append(byPurpose[entry.Purpose], entry)
	}
	return marshalKeyTest(t, byPurpose)
}

func entryKeyTest(t *testing.T, master string, state secrets.StorageKeyState) secrets.WrappedStorageKey {
	t.Helper()
	purpose := ports.SecretPurpose("registry-pull")
	pub, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	requireKeyTest(t, err)
	id, err := secrets.StorageKeyID(pub)
	requireKeyTest(t, err)
	return secrets.WrappedStorageKey{Purpose: purpose, KeyID: id, Wrapped: wrapped, State: state}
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

func TestInsecureRoleKeyFilesPreventStartup(t *testing.T) {
	for name, create := range map[string]func(*testing.T, string){
		"mode 0600": func(t *testing.T, path string) { writeKeyTest(t, path, []byte("key"), 0o600) },
		"mode 0644": func(t *testing.T, path string) {
			writeKeyTest(t, path, []byte("key"), 0o400)
			requireKeyTest(t, os.Chmod(path, 0o644))
		},
		"symbolic link": func(t *testing.T, path string) {
			writeKeyTest(t, path+".target", []byte("key"), 0o400)
			requireKeyTest(t, os.Symlink(path+".target", path))
		},
		"hard link": func(t *testing.T, path string) {
			writeKeyTest(t, path, []byte("key"), 0o400)
			requireKeyTest(t, os.Link(path, path+".alias"))
		},
		"directory":  func(t *testing.T, path string) { requireKeyTest(t, os.Mkdir(path, 0o400)) },
		"named pipe": func(t *testing.T, path string) { requireKeyTest(t, syscall.Mkfifo(path, 0o400)) },
		"other owner": func(t *testing.T, path string) {
			if os.Geteuid() != 0 {
				t.Skip("chown to another UID needs root; test/integration/roles/uid_boundaries.py runs this case")
			}
			writeKeyTest(t, path, []byte("key"), 0o400)
			requireKeyTest(t, os.Chown(path, 65534, 65534))
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key")
			create(t, path)
			t.Setenv(recipientsFile, path)
			if err := (apiEnvironment{}).serve(t.Context(), &bytes.Buffer{}); !errors.Is(err, errSecretKeyPermissions) {
				t.Fatalf("API started with an insecure recipients file: %v", err)
			}
			for _, insecure := range []string{secretMasterFile, wrappedKeysFile} {
				t.Setenv(secretMasterFile, "")
				t.Setenv(wrappedKeysFile, "")
				t.Setenv(insecure, path)
				var output bytes.Buffer
				if code := runWorkerRole(t.Context(), &output, workerRoleConfig(t)); code != 1 ||
					output.String() != "worker secret key file ownership or mode is invalid\n" {
					t.Fatalf("worker started with insecure %s: %s", insecure, output.String())
				}
			}
		})
	}
}

func TestSecretKeyFileRejectsReplacementBetweenStatAndOpen(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	writeKeyTest(t, first, []byte("first"), 0o400)
	writeKeyTest(t, second, []byte("second"), 0o400)
	before, err := os.Stat(first)
	requireKeyTest(t, err)
	opened, err := os.Stat(second)
	requireKeyTest(t, err)
	if sameSecretKeyFile(before, opened, masterKeyLimit) {
		t.Fatal("accepted a replacement file with the same owner and mode")
	}
}

func workerRoleConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dsn := filepath.Join(dir, "dsn")
	writeKeyTest(t, dsn, []byte("postgres://localhost/test"), 0o600)
	path := filepath.Join(dir, "server.json")
	writeKeyTest(t, path, []byte(fmt.Sprintf(`{"Installation":"00000000-0000-4000-8000-000000000001","DatabaseDSNFile":%q}`, dsn)), 0o600)
	return path
}
