//go:build unix

package bootstrap

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codename-dev/codename/internal/client/rest"
)

const (
	canary = "cdn_ai_fixture-canary"
	org    = "00000000-0000-4000-8000-000000000041"
)

func configDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func putFile(t *testing.T, dir, name, contents string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestContextPermissionsAndAtomicUse(t *testing.T) {
	dir := configDirectory(t)
	store := &contextStore{dir: dir}
	ctx := t.Context()
	if active, err := store.Active(ctx); err != nil || active != "" {
		t.Fatal("missing configuration should have no active context")
	}
	const config = `{"active":"first","contexts":{"first":{"server":"https://first.example"},"second":{"server":"https://second.example","credentialRef":"ai"}}}`
	path := putFile(t, dir, contextsName, config, 0o644)
	if _, err := store.Active(ctx); !errors.Is(err, errContext) {
		t.Fatal("accepted a group-readable context file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Use(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode() != 0o600 {
		t.Fatal("context replacement did not stay private")
	}
	if active, err := store.Active(ctx); err != nil || active != "second" {
		t.Fatal("active context was not updated")
	}
	saved, err := store.Load(ctx, "second")
	if err != nil || saved.Server != "https://second.example" || saved.CredentialRef != "ai" {
		t.Fatal("saved context unavailable")
	}
	if err := os.Rename(path, filepath.Join(dir, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("original", path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Active(ctx); !errors.Is(err, errContext) {
		t.Fatal("accepted symlink for context file")
	}
}

func TestKeyringUnavailableGracefullyUsesProtectedEnvironment(t *testing.T) {
	var calls atomic.Int32
	var onWire atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		onWire.Store(r.Header.Get("Authorization") == "Bearer "+canary)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"code":"E-AUTH-001","status":401,"detail":%q,"requestId":%q}`, canary, canary)
	}))
	defer server.Close()
	configDir := configuredContext(t, server)
	env := map[string]string{"CODENAME_SERVER": server.URL, "CODENAME_ORG": org}
	var stdout, stderr bytes.Buffer
	options := Options{Getenv: func(key string) string { return env[key] }, ConfigDir: configDir, Stdout: &stdout, Stderr: &stderr}
	var lookups, writes int
	credentials := credentialStore{
		get: func(_, _ string) (string, error) {
			lookups++
			return "", errors.New(canary)
		},
		set: func(_, _, _ string) error {
			writes++
			return errors.New(canary)
		},
	}
	assertExit := func(args []string, want int) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if got := run(t.Context(), args, options, credentials); got != want {
			t.Fatalf("exit %d, want %d", got, want)
		}
		if bytes.Contains(stdout.Bytes(), []byte(canary)) || bytes.Contains(stderr.Bytes(), []byte(canary)) ||
			slices.ContainsFunc(args, func(arg string) bool { return strings.Contains(arg, canary) }) {
			t.Fatal("credential appeared in output or argv")
		}
	}
	assertExit([]string{"status"}, 3)
	if calls.Load() != 0 || lookups != 1 {
		t.Fatal("missing keyring credential should fail before transport")
	}
	env[tokenEnv] = canary
	assertExit([]string{"status"}, 3)
	if calls.Load() != 1 || lookups != 1 || !onWire.Load() {
		t.Fatal("protected credential did not bypass unavailable keyring")
	}
	assertExit([]string{"context", "credential", "set"}, 3)
	if writes != 1 {
		t.Fatal("OS credential save was not attempted")
	}
	names, err := os.ReadDir(configDir)
	if err != nil || len(names) != 2 {
		t.Fatal("unexpected file written")
	}
	root, err := os.OpenRoot(configDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := readFile(root, contextsName, maxContextBytes, 0o600)
	if err != nil || bytes.Contains(data, []byte(canary)) {
		t.Fatal("protected credential reached context file")
	}
}

func configuredContext(t *testing.T, server *httptest.Server) string {
	t.Helper()
	dir := configDirectory(t)
	putFile(t, dir, "ca.pem", string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	})), 0o644)
	putFile(t, dir, contextsName, fmt.Sprintf(
		`{"active":"local","contexts":{"local":{"server":%q,"organization":%q,"credentialRef":"ai","caFile":"ca.pem"}}}`,
		server.URL, org), 0o600)
	return dir
}

func TestKeyringCredentialIsBoundToContext(t *testing.T) {
	record := map[string]string{}
	credentials := credentialStore{
		get: func(service, account string) (string, error) { return record[service+"/"+account], nil },
		set: func(service, account, token string) error {
			record[service+"/"+account] = token
			return nil
		},
	}
	entry := contextEntry{Server: "https://one.example", Organization: org, CredentialRef: "primary"}
	env := map[string]string{"CODENAME_SERVER": entry.Server, "CODENAME_ORG": org, tokenEnv: canary}
	getenv := func(key string) string { return env[key] }
	if err := credentials.save(t.Context(), entry, getenv); err != nil {
		t.Fatal(err)
	}
	token, err := credentials.load(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	token.Destroy()
	changed := entry
	changed.Server = "https://two.example"
	if err := credentials.save(t.Context(), changed, getenv); !errors.Is(err, errCredential) {
		t.Fatal("credential was saved for another origin")
	}
	changed.Organization = ""
	for _, different := range []contextEntry{changed, {Server: entry.Server, CredentialRef: entry.CredentialRef}} {
		if _, err := credentials.load(t.Context(), different); !errors.Is(err, errCredential) {
			t.Fatal("credential was inherited by a different origin or scope")
		}
	}
}

func TestMCPAssemblyUsesSharedRESTClient(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(rest.RequestIDHeader) == "" || r.Header.Get("Authorization") != "Bearer "+canary ||
			r.Header.Get("Accept") != "application/json" {
			t.Error("MCP did not use the management transport")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dir := configuredContext(t, server)
	var stdout, stderr bytes.Buffer
	served := false
	options := Options{
		Getenv: func(name string) string {
			return map[string]string{tokenEnv: canary, "CODENAME_SERVER": server.URL, "CODENAME_ORG": org}[name]
		},
		ConfigDir: dir, Stdout: &stdout, Stderr: &stderr, MCPSpec: strings.NewReader("{}"), MCPToolsets: []string{"read"},
		MCP: func(ctx context.Context, spec io.Reader, api *rest.Client, sets []string) error {
			served = true
			if spec == nil || !slices.Equal(sets, []string{"servers", "backups"}) {
				t.Fatal("MCP dependencies missing")
			}
			response, err := api.GetAccess(ctx, nil)
			if err != nil {
				return err
			}
			_ = response.Body.Close()
			return errors.New(canary)
		},
	}
	if code := Run(t.Context(), []string{"mcp", "serve", "--toolsets", "servers,backups", "--response-budget", "65536"}, options); code != 9 || !served {
		t.Fatal("MCP assembly did not relay failure")
	}
	if stdout.Len() != 0 || strings.Contains(stderr.String(), canary) {
		t.Fatal("MCP polluted stdout or leaked diagnostics")
	}
}

func TestHumanSessionUsesKeyringAndStdin(t *testing.T) {
	const password = "example-password"
	const session = "cdn_session_test-credential"
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/login":
			if r.Header.Get("Authorization") != "" || !bytes.Contains(body, []byte(password)) {
				t.Error("login request credentials")
			}
			_, _ = io.WriteString(w, `{"challengeToken":"cdn_login_test-challenge"}`)
		case "/api/v1/auth/login/verify":
			if !bytes.Contains(body, []byte("123456")) {
				t.Error("missing TOTP")
			}
			_, _ = io.WriteString(w, `{"sessionToken":"`+session+`","session":{"mfaVerified":true,"subjectRef":"00000000-0000-4000-8000-000000000041","expiresAt":"2030-01-01T00:00:00Z"}}`)
		case "/api/v1/auth/logout":
			if r.Header.Get("Authorization") != "Bearer "+session {
				t.Error("stored session did not reach logout")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	var stdout, stderr bytes.Buffer
	var stored string
	credentials := credentialStore{
		get:    func(_, _ string) (string, error) { return stored, nil },
		set:    func(_, _, value string) error { stored = value; return nil },
		delete: func(_, _ string) error { stored = ""; return nil },
	}
	options := Options{ConfigDir: configuredContext(t, server), Stdout: &stdout, Stderr: &stderr,
		Getenv: func(string) string { return "" }, Stdin: strings.NewReader(`{"account":"admin","password":"` + password + `","totp":"123456"}`)}
	if exit := run(t.Context(), []string{"login", "--from-stdin"}, options, credentials); exit != 0 || stored != session {
		t.Fatalf("login exit %d: %s", exit, stderr.String())
	}
	options.Stdin = strings.NewReader("{}")
	if exit := run(t.Context(), []string{"auth", "logout", "--from-stdin"}, options, credentials); exit != 0 || stored != "" {
		t.Fatalf("logout exit %d: %s", exit, stderr.String())
	}
	if output := stdout.String() + stderr.String(); strings.Contains(output, session) || strings.Contains(output, password) ||
		strings.Contains(output, "123456") || requests.Load() != 3 {
		t.Fatal("credentials in output or unexpected request count")
	}
}

func TestLogoutClearsKeyringWhenAPIFails(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	var deleted bool
	credentials := credentialStore{
		get:    func(_, _ string) (string, error) { return "cdn_session_test-credential", nil },
		delete: func(_, _ string) error { deleted = true; return nil },
	}
	options := Options{ConfigDir: configuredContext(t, server), Getenv: func(string) string { return "" },
		Stdin: strings.NewReader("{}")}
	if exit := run(t.Context(), []string{"auth", "logout", "--from-stdin"}, options, credentials); exit == 0 || !deleted {
		t.Fatalf("failed logout exit %d, keyring deleted %v", exit, deleted)
	}
}
