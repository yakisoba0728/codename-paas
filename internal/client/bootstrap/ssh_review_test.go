package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/client/rest"
)

func TestSSHHostPromptRequiresExactFingerprint(t *testing.T) {
	if confirmedFingerprint("yes\n", "SHA256:expected", nil) || confirmedFingerprint(" SHA256:expected\n", "SHA256:expected", nil) {
		t.Fatal("host prompt accepted an inexact fingerprint")
	}
	if !confirmedFingerprint("SHA256:expected\n", "SHA256:expected", nil) {
		t.Fatal("exact fingerprint was not accepted")
	}
}

func TestNonInteractiveSSHDoesNotConfirmUnknownHost(t *testing.T) {
	if canConfirmSSH(cli.SSHConnection{NonInteractive: true}, true) {
		t.Fatal("non-interactive SSH can prompt")
	}
}

func TestSavedSSHRoutePersistsWithoutExplicitPin(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, contextsName), []byte(`{"active":"team","contexts":{"team":{"server":"https://cp.example","credentialRef":"team"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &contextStore{dir: dir}
	saved, err := store.Load(t.Context(), "team")
	if err != nil {
		t.Fatal(err)
	}
	ssh := cli.SSHConnection{Endpoint: "operator@bastion", RemotePort: "7400", Fingerprint: "SHA256:temporary"}
	if err := store.saveSSH(t.Context(), saved, ssh); err != nil {
		t.Fatal(err)
	}
	fresh, err := (&contextStore{dir: dir}).Load(t.Context(), "team")
	if err != nil || fresh.SSH.Endpoint != ssh.Endpoint || fresh.SSH.RemotePort != ssh.RemotePort || fresh.SSH.Fingerprint != "" || fresh.Server != saved.Server {
		t.Fatalf("wrong saved route: %+v, err=%v", fresh.SSH, err)
	}
}

func TestSSHConnectorOmitsPromptWhenNonInteractive(t *testing.T) {
	for _, noninteractive := range []bool{true, false} {
		options := Options{Getenv: func(string) string { return "" }}
		called := false
		_, _, err := options.managementClientWithSSH(t.Context(), cli.SSHConnection{
			Endpoint: "operator@bastion", NonInteractive: noninteractive,
		}, rest.Options{}, true, func(_ context.Context, _ rest.Options, settings rest.SSHOptions) (*rest.Client, func(), error) {
			called = true
			if (settings.ConfirmHost == nil) != noninteractive {
				t.Errorf("noninteractive=%t supplied wrong host confirmation callback", noninteractive)
			}
			return nil, nil, nil
		})
		if !called || err != nil {
			t.Fatalf("SSH connector not reached: %v", err)
		}
	}
}
