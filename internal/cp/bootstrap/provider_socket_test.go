package bootstrap

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
)

func TestProviderRecipientsArePurposeLimited(t *testing.T) {
	t.Setenv("CODENAME_PROVIDER_MATERIAL_SOCKET", "/run/codename/test-provider.sock")
	t.Setenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID", "12345")
	for _, purpose := range []ports.SecretPurpose{"connector", "tailnet-join"} {
		t.Run(string(purpose), func(t *testing.T) {
			recipient := testRecipientFile(t, 0o400, purpose, "registry-pull")
			keys, err := LoadAPIRecipients()
			if err != nil {
				t.Fatal(err)
			}
			// The socket receives the startup snapshot and must survive removal
			// of the file setting after the shared read.
			t.Setenv("CODENAME_SECRET_RECIPIENTS_FILE", "")
			socket, err := configuredProviderMaterial(nil, ports.ID{1}, keys)
			if err != nil {
				t.Fatal(err)
			}
			intake := socket.Intake.(postgres.ProviderIntake)
			material := ports.SealedProviderMaterial{
				Version: ports.SecretVersionRef{Purpose: purpose},
				Sealed:  ports.SealedValue{KeyID: sha256.Sum256([]byte(recipient)), Ciphertext: make([]byte, 40)},
			}
			if !intake.ActiveKey(material) {
				t.Fatal("provider socket rejected the shared recipient for an issued purpose")
			}
			material.Version.Purpose = "registry-pull"
			if intake.ActiveKey(material) {
				t.Fatal("provider socket authorized a registry recipient")
			}
		})
	}
}

func TestProviderRecipientsRefuseMissingPurposeAndWritableFile(t *testing.T) {
	t.Setenv("CODENAME_PROVIDER_MATERIAL_SOCKET", "/run/codename/test-provider.sock")
	t.Setenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID", "12345")
	testRecipientFile(t, 0o400, "registry-pull")
	keys, err := LoadAPIRecipients()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configuredProviderMaterial(nil, ports.ID{1}, keys); !errors.Is(err, errAPIConfiguration) {
		t.Fatal("provider socket accepted a file without any provider-issued purpose")
	}
	testRecipientFile(t, 0o600, "connector")
	if _, err := LoadAPIRecipients(); !errors.Is(err, errAPIConfiguration) {
		t.Fatal("API loaded a writable recipient file")
	}
}

func testRecipientFile(t *testing.T, mode os.FileMode, purposes ...ports.SecretPurpose) string {
	t.Helper()
	recipient, identity, err := secrets.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	identity.Destroy()
	recipients := make(map[ports.SecretPurpose]string, len(purposes))
	for _, purpose := range purposes {
		recipients[purpose] = recipient
	}
	data, err := json.Marshal(recipients)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "secret-recipients.json")
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODENAME_SECRET_RECIPIENTS_FILE", path)
	return recipient
}
