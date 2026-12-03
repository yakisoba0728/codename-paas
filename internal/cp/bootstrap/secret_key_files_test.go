package bootstrap

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
)

func TestInstallationKeysRetainRetiredIdentity(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	keyTestOK(t, err)
	defer func() { _ = root.Close() }()
	public, master, err := secrets.GenerateMasterKey()
	keyTestOK(t, err)
	defer master.Destroy()
	manifest := wrappedKeyManifest{Master: public, Active: make(map[ports.SecretPurpose]string),
		Identities: make(map[ports.SecretPurpose][]secrets.Ciphertext)}
	keyTestOK(t, manifest.add("runtime"))
	retired := manifest.Active["runtime"]
	keyTestOK(t, manifest.add("runtime"))
	if retired == manifest.Active["runtime"] || len(manifest.Identities["runtime"]) != 2 {
		t.Fatal("rotation lost the previous identity or kept the same active identity")
	}
	old, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": retired})
	keyTestOK(t, err)
	old, err = old.Unlock(master, manifest.Identities)
	keyTestOK(t, err)
	keyTestOK(t, old.CheckActive())
	wrapped, err := json.Marshal(manifest)
	keyTestOK(t, err)
	recipients, err := json.Marshal(manifest.Active)
	keyTestOK(t, err)
	f := secretKeyFiles{wrapped: filepath.Join(root.Name(), "wrapped"), recipients: filepath.Join(root.Name(), "recipients"),
		workerUID: os.Geteuid(), apiUID: os.Geteuid()}
	keyTestOK(t, publishKeyFile(root, "wrapped", f.workerUID, wrapped, false))
	keyTestOK(t, publishKeyFile(root, "recipients", f.apiUID, recipients, false))
	if err := publishKeyFile(root, "wrapped", f.workerUID, []byte("replacement"), false); err == nil {
		t.Fatal("initialization overwrote an existing key file")
	}
	exported, err := f.backupKeys(t.Context())
	keyTestOK(t, err)
	keyTestOK(t, master.Reveal(func(raw []byte) error {
		if bytes.Contains(exported.Wrapped, raw) || bytes.Contains(exported.Recipients, raw) {
			t.Fatal("backup files include the installation master key")
		}
		return nil
	}))
	if _, err := readRecipients(f.recipients, f.apiUID+1); err == nil {
		t.Fatal("the recipient file passed with another role's UID")
	}
	keyTestOK(t, root.Chmod("recipients", 0o600))
	if _, err := f.backupKeys(t.Context()); err == nil {
		t.Fatal("the recipient file passed with mode 0600")
	}
}

func keyTestOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
