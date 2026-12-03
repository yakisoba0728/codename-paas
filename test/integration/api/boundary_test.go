//go:build linux

package api_test

// R1V adversarial checks for the IR-1 C REST surface, listeners and the
// bootstrap socket.

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

const r1vConfirm = `{"kind":"confirmation","environmentRef":"` + organizationID + `","risk":"sensitive","maxChanges":1}`

func TestR1VRejectsBeforeEffects(t *testing.T) {
	f := &fixture{}
	c := start(t, f)
	tests := []rejectedRequest{
		{name: "host mismatch", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Host", "evil.example"}, code: errcode.AUTH002},
		{name: "origin with path", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Origin", origin + "/"}, code: errcode.AUTH002},
		{name: "origin null", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Origin", "null"}, code: errcode.AUTH002},
		{name: "content encoding", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Content-Encoding", "gzip"}, code: errcode.REQ004},
		{name: "duplicate content type", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Content-Type", "application/json", "Content-Type", "application/json"}, code: errcode.REQ004},
		{name: "foreign charset", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Content-Type", "application/json; charset=latin1"}, code: errcode.REQ004},
		{name: "token without idempotency key", method: "POST", path: "/api/v1/organizations/" + organizationID + "/tokens", body: r1vConfirm,
			headers: []string{"Authorization", "Bearer session", "Codename-Step-Up", strings.Repeat("s", 43)}, code: errcode.REQ001},
		{name: "token short idempotency key", method: "POST", path: "/api/v1/organizations/" + organizationID + "/tokens", body: r1vConfirm,
			headers: []string{"Authorization", "Bearer session", "Codename-Step-Up", strings.Repeat("s", 43), "Idempotency-Key", "short-key-15chr"}, code: errcode.REQ001},
		{name: "token non-ascii idempotency key", method: "POST", path: "/api/v1/organizations/" + organizationID + "/tokens", body: r1vConfirm,
			headers: []string{"Authorization", "Bearer session", "Codename-Step-Up", strings.Repeat("s", 43), "Idempotency-Key", "키키키키키키키키키키키키키키키키"}, code: errcode.REQ001},
		{name: "token without step-up", method: "POST", path: "/api/v1/organizations/" + organizationID + "/tokens", body: r1vConfirm,
			headers: []string{"Authorization", "Bearer session", "Idempotency-Key", "valid-idempotency-key-0001"}, code: errcode.REQ001},
		{name: "token other organization hidden", method: "POST", path: "/api/v1/organizations/00000000-0000-4000-8000-000000000099/tokens", body: r1vConfirm,
			headers: []string{"Authorization", "Bearer session", "Codename-Step-Up", strings.Repeat("s", 43), "Idempotency-Key", "valid-idempotency-key-0001"}, code: errcode.RES001},
		{name: "bootstrap over management", method: "POST", path: "/api/v1/bootstrap/begin", body: login, headers: []string{"Authorization", "Bearer " + setup}, code: errcode.RES001},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := c.management
			if tt.unix {
				target = c.unix
			}
			response := sendR1V(t, target, tt)
			defer func() { _ = response.Body.Close() }()
			assertProblem(t, response, tt.code)
		})
	}
	// 길이 없는(chunked) 과대 본문.
	t.Run("chunked oversized", func(t *testing.T) {
		response := sendR1V(t, c.management, rejectedRequest{method: "POST", path: "/api/v1/auth/login", body: strings.Repeat(" ", (1<<20)+1), headers: []string{"X-R1V-Chunked", "1"}})
		defer func() { _ = response.Body.Close() }()
		assertProblem(t, response, errcode.REQ003)
	})
	if f.calls.Load() != 0 {
		t.Fatalf("rejected requests caused %d effects", f.calls.Load())
	}
}

func TestOrganizationHandlerDenialIsHidden(t *testing.T) {
	f := &fixture{denyToken: true}
	c := start(t, f)
	response := sendR1V(t, c.management, rejectedRequest{
		method: "POST", path: "/api/v1/organizations/" + organizationID + "/tokens", body: r1vConfirm,
		headers: []string{"Authorization", "Bearer session", "Codename-Step-Up", strings.Repeat("s", 43), "Idempotency-Key", "valid-idempotency-key-0001"},
	})
	defer func() { _ = response.Body.Close() }()
	assertProblem(t, response, errcode.RES001)
	if f.calls.Load() != 1 {
		t.Fatal("request did not reach the organization handler")
	}
}

// 흔한 JSON 클라이언트 Accept 값.
func TestR1VAcceptCharsetParameter(t *testing.T) {
	f := &fixture{}
	c := start(t, f)
	for _, accept := range []string{"application/json; charset=utf-8", "application/problem+json, application/json"} {
		response := sendR1V(t, c.management, rejectedRequest{method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Accept", accept}})
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("Accept %q returned %d", accept, response.StatusCode)
		}
	}
}

func sendR1V(t *testing.T, target *client.ClientWithResponses, tt rejectedRequest) *http.Response {
	t.Helper()
	concrete := target.ClientInterface.(*client.Client)
	chunked, host := false, ""
	var headers []string
	for i := 0; i < len(tt.headers); i += 2 {
		switch tt.headers[i] {
		case "X-R1V-Chunked":
			chunked = true
		case "Host":
			host = tt.headers[i+1]
		default:
			headers = append(headers, tt.headers[i], tt.headers[i+1])
		}
	}
	var body io.Reader = strings.NewReader(tt.body)
	if chunked {
		body = io.MultiReader(strings.NewReader(tt.body))
	}
	r, err := http.NewRequestWithContext(t.Context(), tt.method, strings.TrimSuffix(concrete.Server, "/")+tt.path, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, editor := range concrete.RequestEditors {
		if err := editor(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	if host != "" {
		r.Host = host
	}
	if err := edit(headers...)(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if tt.body != "" && r.Header.Get("Content-Type") == "" {
		r.Header.Set("Content-Type", "application/json")
	}
	response, err := concrete.Client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestR1VListenerBinding(t *testing.T) {
	f := &fixture{}
	cases := []struct {
		name, address, profile, termination, origin string
	}{
		{"local wildcard v4", "0.0.0.0:0", "local", "edge", origin},
		{"local wildcard v6", "[::]:0", "local", "edge", origin},
		{"local private", "10.0.0.1:0", "local", "edge", origin},
		{"local hostname", "localhost:0", "local", "edge", origin},
		{"lan wildcard", "0.0.0.0:0", "lan", "local", origin},
		{"lan loopback", "127.0.0.1:0", "lan", "local", origin},
		{"edge on wildcard", "0.0.0.0:0", "public", "edge", origin},
		{"tailscale on wildcard", "0.0.0.0:0", "tailscale", "tailscale", origin},
		{"local plaintext https origin", "127.0.0.1:0", "local", "local", origin},
		{"public not ready", "127.0.0.1:0", "public", "edge", origin},
		{"local TLS on wildcard", "0.0.0.0:0", "local", "local", origin},
		{"local TLS on private", "10.0.0.1:0", "local", "local", origin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			config := bootstrap.APIConfig{
				ManagementAddress: tc.address, ManagementOrigin: tc.origin, BootstrapSocket: filepath.Join(dir, "setup.sock"),
				AccessProfile: tc.profile, IsolationProfile: "standard", TLSTermination: tc.termination,
			}
			if strings.HasPrefix(tc.name, "local TLS") {
				config.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			api, err := bootstrap.StartAPI(ctx, config, f.dependencies())
			if err == nil {
				cancel()
				_ = api.Wait()
				t.Fatalf("listener accepted %s %s/%s", tc.address, tc.profile, tc.termination)
			}
			if _, statErr := os.Lstat(config.BootstrapSocket); statErr == nil {
				t.Fatalf("rejected configuration left a socket")
			}
		})
	}
}

func TestBootstrapSocket(t *testing.T) {
	f := &fixture{}
	listen := func(t *testing.T, socket string) error {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		config := bootstrap.APIConfig{
			ManagementAddress: "127.0.0.1:0", ManagementOrigin: origin, BootstrapSocket: socket,
			AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "edge",
		}
		api, err := bootstrap.StartAPI(ctx, config, f.dependencies())
		if err != nil {
			return err
		}
		cancel()
		return api.Wait()
	}
	t.Run("group readable directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := listen(t, filepath.Join(dir, "setup.sock")); err == nil {
			t.Fatal("0750 directory accepted")
		}
	})
	t.Run("symlinked directory", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if err := listen(t, filepath.Join(link, "setup.sock")); err == nil {
			t.Fatal("symlinked socket directory accepted")
		}
	})
	checkWritableBootstrapAncestor(t, listen)
	checkStaleBootstrapSocket(t, listen)
}

func checkWritableBootstrapAncestor(t *testing.T, listen func(*testing.T, string) error) {
	t.Helper()
	t.Run("writable ancestor", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0o777); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(base, "run")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := listen(t, filepath.Join(dir, "setup.sock")); err == nil {
			t.Fatal("world-writable non-sticky ancestor accepted")
		}
	})
}

func checkStaleBootstrapSocket(t *testing.T, listen func(*testing.T, string) error) {
	t.Helper()
	t.Run("stale", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		socket := filepath.Join(dir, "setup.sock")
		crashed, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		crashed.SetUnlinkOnClose(false)
		_ = crashed.Close()
		err = listen(t, socket)
		t.Logf("restart with a stale socket entry from a killed process: %v", err)
		if err != nil {
			t.Errorf("R1V-SOCKET: API cannot restart after an unclean exit until an operator removes %s", filepath.Base(socket))
		}
	})
}
