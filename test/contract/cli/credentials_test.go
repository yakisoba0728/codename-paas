package cli_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestLoginAliasStoresSessionWithoutDisclosingCredentials(t *testing.T) {
	const token = "cdn_session_synthetic-test-value"
	const challenge = "cdn_login_synthetic-test-challenge"
	const password = "synthetic-password"
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, request *http.Request) {
		call := calls.Add(1)
		respondLogin(t, w, request, call, password, challenge, token)
	}, map[string]string{})
	options.Contexts = &fakeContexts{active: "team", contexts: map[string]cli.SavedContext{
		"team": {Name: "team", Server: options.Getenv("CODENAME_SERVER"), CredentialRef: "keyring"},
	}}
	var saveCount int
	options.SaveSession = func(_ context.Context, saved cli.SavedContext, _ cli.Connection, value secretvalue.Value) error {
		saveCount++
		if saved.CredentialRef != "keyring" {
			t.Error("credential was not bound to the selected context")
		}
		return value.Reveal(func(raw []byte) error {
			if string(raw) != token {
				t.Error("session token was not persisted")
			}
			return nil
		})
	}
	directClient := options.NewClient
	var sshObserved bool
	options.NewClient = func(ctx context.Context, link cli.Connection) (client.ClientInterface, error) {
		if link.SSH.Endpoint == "operator@ssh.example:2222" && link.SSH.NonInteractive && link.Origin == options.Getenv("CODENAME_SERVER") {
			sshObserved = true
		}
		return directClient(ctx, link)
	}
	for _, args := range [][]string{
		{"auth", "login"},
		{"login", "--ssh", "operator@ssh.example:2222", "--non-interactive"},
	} {
		options.Stdin = strings.NewReader(`{"account":"owner","password":"` + password + `","totp":"123456"}`)
		got := invoke(t, options, append(args, "--from-stdin", "--lang=ko", "-o", "json")...)
		requireStatus(t, got, 0)
		if strings.Contains(got.out+got.errout, token) || strings.Contains(got.out+got.errout, challenge) ||
			!strings.Contains(got.errout, "경고") || !strings.Contains(got.out, orgID) {
			t.Errorf("unexpected login result: %+v", got)
		}
	}
	if !sshObserved {
		t.Error("login alias did not retain the management origin and SSH flags")
	}
	if calls.Load() != 4 || saveCount != 2 {
		t.Fatalf("login requests = %d, saved sessions = %d", calls.Load(), saveCount)
	}
}

func respondLogin(t *testing.T, w http.ResponseWriter, request *http.Request, call int32, password, challenge, token string) {
	t.Helper()
	var body map[string]string
	if request.Method != "POST" || request.Header.Get("Authorization") != "" || json.NewDecoder(request.Body).Decode(&body) != nil {
		t.Error("unexpected login request")
	}
	switch call % 2 {
	case 1:
		if request.URL.Path != "/api/v1/auth/login" || body["password"] != password || body["totp"] != "" {
			t.Error("login must send the password only to the first operation")
		}
		respond(w, 200, `{"challengeToken":"`+challenge+`"}`)
	case 0:
		if request.URL.Path != "/api/v1/auth/login/verify" || body["challengeToken"] != challenge || body["password"] != "" {
			t.Error("login must use the received challenge for its second operation")
		}
		respond(w, 200, `{"sessionToken":"`+token+`","publicExposure":true,"session":{"expiresAt":"2030-01-01T00:00:00Z","subjectRef":"`+orgID+`","mfaVerified":true}}`)
	}
}

func TestTokenCreateUsesPrivateFiles(t *testing.T) {
	proof := strings.Repeat("p", 43)
	token := "cdn_ai_" + strings.Repeat("z", 43)
	dir := t.TempDir()
	proofPath := filepath.Join(dir, "proof")
	credentialPath := filepath.Join(dir, "token")
	if err := os.WriteFile(proofPath, []byte(proof+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		var body map[string]any
		if request.URL.Path != "/api/v1/organizations/"+orgID+"/tokens" || request.Method != "POST" ||
			request.Header.Get("Codename-Step-Up") != proof || request.Header.Get("Idempotency-Key") == "" ||
			json.NewDecoder(request.Body).Decode(&body) != nil || body["kind"] != "ai" {
			t.Error("invalid token issuance request")
		}
		respond(w, 201, `{"token":"`+token+`","metadata":{"uid":"`+appID+`"}}`)
	}, map[string]string{"CODENAME_ORG": orgID})
	args := []string{"token", "create", "--kind", "ai", "--from-stdin", "--step-up-file", proofPath,
		"--credential-file", credentialPath, "-o", "json"}
	options.Stdin = strings.NewReader("{}")
	got := invoke(t, options, args...)
	requireStatus(t, got, 0)
	if !strings.Contains(got.out, appID) || strings.Contains(got.out+got.errout, token) || strings.Contains(got.out+got.errout, proof) {
		t.Errorf("unsafe token result: %+v", got)
	}
	info, err := os.Stat(credentialPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("invalid credential file: %+v, %v", info, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	stored, err := root.ReadFile("token")
	if err != nil || string(stored) != token+"\n" {
		t.Fatal("one-time credential was not delivered to the protected file")
	}
	options.Stdin = strings.NewReader("{}")
	requireStatus(t, invoke(t, options, args...), 2)
	if calls.Load() != 1 {
		t.Fatal("an existing credential file allowed another issuance")
	}
}

func TestStatusReusesSavedSSHRoute(t *testing.T) {
	options := optionsFor(t, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, 200, `{}`)
	}, map[string]string{})
	origin := options.Getenv("CODENAME_SERVER")
	ssh := cli.SSHConnection{Endpoint: "operator@bastion.example", RemotePort: "7400"}
	options.Contexts = &fakeContexts{active: "team", contexts: map[string]cli.SavedContext{
		"team": {Name: "team", Server: origin, SSH: ssh},
	}}
	direct := options.NewClient
	options.NewClient = func(ctx context.Context, link cli.Connection) (client.ClientInterface, error) {
		if link.Origin != origin || link.SSH != ssh {
			t.Fatalf("status did not route via saved SSH settings: %+v", link.SSH)
		}
		return direct(ctx, link)
	}
	requireStatus(t, invoke(t, options, "status", "-o", "json"), 0)
}
