package bootstrap

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/platform/config"
)

func TestConnectorBootstrapPreservesAnExistingEnrollmentFile(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "state")
	sessionPath := filepath.Join(dir, "session.json")
	template := filepath.Join(parent, "template.json")
	var signer [32]byte
	signer[0] = 1
	value := sessionConfig{
		Role: clusterConnector, ReturnDirectory: dir, EnrollmentAddress: "https://enrollment.example.test:7444",
		InstallationID: enrollID(enrollInstallation), OrganizationID: enrollID(enrollOrganization),
		TargetID: enrollID(enrollTarget), TrustGeneration: 1,
		SigningKeyID: "work", SigningPublicKey: hex.EncodeToString(signer[:]),
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(template, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := prepareEnrollmentConfig(sessionPath, template); err != nil {
		t.Fatal(err)
	}
	original, err := config.ReadPrivate(sessionPath)
	if err != nil || !bytes.Equal(original, raw) {
		t.Fatalf("bootstrap configuration changed or unreadable: %v", err)
	}
	info, err := os.Stat(sessionPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("invalid bootstrap file permissions: %v", err)
	}
	if err := os.Remove(template); err != nil {
		t.Fatal(err)
	}
	if err := prepareEnrollmentConfig(sessionPath, template); err != nil {
		t.Fatal(err)
	}
	again, err := config.ReadPrivate(sessionPath)
	if err != nil || !bytes.Equal(again, original) {
		t.Fatalf("restart replaced the existing configuration: %v", err)
	}
}
