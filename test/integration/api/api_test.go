//go:build linux

package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	managementHost = "manage.example.test"
	origin         = "https://" + managementHost
	organizationID = "00000000-0000-4000-8000-000000000042"
	login          = `{"account":"operator","password":"synthetic-password"}`
	setup          = "cdn_st_synthetic"
)

var fixtureID = server.UID{6: 0x40, 8: 0x80, 15: 0x42}

type fixture struct {
	ready     atomic.Bool
	calls     atomic.Int64
	public    bool
	denyToken bool
}

func (f *fixture) dependencies() bootstrap.APIDependencies {
	return bootstrap.APIDependencies{
		ReadAccess: func(context.Context) (bootstrap.AccessState, error) {
			return bootstrap.AccessState{Ready: f.ready.Load(), AdminMFAConfigured: f.ready.Load(), LoginRateLimitEnabled: true}, nil
		},
		Authorize: f.authorize,
		StartLogin: func(context.Context, server.LoginInput) (server.MFAChallenge, error) {
			f.calls.Add(1)
			return server.MFAChallenge{ChallengeToken: strings.Repeat("a", 43), ExpiresAt: time.Now().UTC().Add(time.Minute), PublicExposure: !f.public}, nil
		},
		FinishLogin: func(context.Context, server.MFAInput) (server.SessionIssued, error) {
			f.calls.Add(1)
			return server.SessionIssued{
				SessionToken: strings.Repeat("b", 43), PublicExposure: !f.public,
				Session: server.SessionStatus{SubjectRef: fixtureID, MfaVerified: true, ExpiresAt: time.Now().UTC().Add(time.Minute)},
			}, nil
		},
		CreateToken: func(context.Context, server.CreateTokenRequestObject) (server.TokenIssued, error) {
			f.calls.Add(1)
			if f.denyToken {
				return server.TokenIssued{}, errcode.AUTH002
			}
			return server.TokenIssued{
				Token: "cdn_cf_" + strings.Repeat("c", 43), PublicExposure: !f.public,
				Metadata: server.TokenMetadata{Uid: fixtureID, Kind: "confirmation", ExpiresAt: time.Now().UTC().Add(time.Minute)},
			}, nil
		},
		BootstrapBegin: func(_ context.Context, token secretvalue.Value, body server.BootstrapBegin) (server.BootstrapChallenge, error) {
			if credential(token) != setup || body.Account != "operator" {
				return server.BootstrapChallenge{}, errcode.AUTH001
			}
			f.calls.Add(1)
			return server.BootstrapChallenge{ChallengeId: fixtureID, TotpURI: "otpauth://totp/operator", ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil
		},
		BootstrapComplete: func(_ context.Context, token secretvalue.Value, body server.BootstrapComplete) (server.BootstrapResult, error) {
			if credential(token) != setup || body.ChallengeId != fixtureID {
				return server.BootstrapResult{}, errcode.AUTH001
			}
			if !f.ready.CompareAndSwap(false, true) {
				return server.BootstrapResult{}, errcode.RES002
			}
			f.calls.Add(1)
			codes := make([]string, 10)
			for i := range codes {
				codes[i] = "synthetic-recovery" + string(rune('a'+i))
			}
			return server.BootstrapResult{SubjectRef: fixtureID, RecoveryCodes: codes}, nil
		},
	}
}

func (f *fixture) authorize(ctx context.Context, auth bootstrap.Authorization) (ports.Principal, error) {
	if ports.RequestIDFromContext(ctx) == (ports.RequestID{}) {
		return ports.Principal{}, errors.New("HTTP request trace missing at the authorization port")
	}
	switch credential(auth.Bearer) {
	case "session":
		switch {
		case auth.Operation == "getAccess" && auth.Policy == "human":
		case auth.Operation == "createToken" && auth.Policy == "human-fresh-mfa" && auth.OrganizationID == organizationID:
		default:
			return ports.Principal{}, errcode.AUTH002
		}
		return model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	case "denied":
		return ports.Principal{}, errcode.AUTH002
	case "backend-error":
		return ports.Principal{}, errors.New("sensitive-backend-canary")
	case "busy":
		return ports.Principal{}, rateLimit{}
	default:
		return ports.Principal{}, errcode.AUTH001
	}
}

type rateLimit struct{}

func (rateLimit) Error() string             { return "sensitive-rate-canary" }
func (rateLimit) Unwrap() error             { return errcode.AUTH004 }
func (rateLimit) RetryAfter() time.Duration { return 2500 * time.Millisecond }

func credential(value secretvalue.Value) string {
	var result string
	_ = value.Reveal(func(plaintext []byte) error {
		result = string(plaintext)
		return nil
	})
	return result
}

type clientPair struct {
	management *client.ClientWithResponses
	unix       *client.ClientWithResponses
}

func start(t *testing.T, f *fixture) clientPair {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "setup.sock")
	config := bootstrap.APIConfig{
		ManagementAddress: "127.0.0.1:0", ManagementOrigin: origin, BootstrapSocket: path,
		AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "edge",
	}
	if f.public {
		config.AccessProfile = "public"
		f.ready.Store(true)
	}
	ctx, cancel := context.WithCancel(t.Context())
	api, err := bootstrap.StartAPI(ctx, config, f.dependencies())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket permissions: %v %v", info, err)
	}

	tcpTransport := &http.Transport{}
	localTransport := unixTransport(path)
	t.Cleanup(func() {
		tcpTransport.CloseIdleConnections()
		localTransport.CloseIdleConnections()
		cancel()
		if err := api.Wait(); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("socket remains after shutdown: %v", err)
		}
	})
	return clientPair{
		management: newClient(t, "http://"+api.ManagementAddress, managementHost, tcpTransport),
		unix:       newClient(t, "http://unix.invalid", "unix.invalid", localTransport),
	}
}

func newClient(t *testing.T, address, host string, transport *http.Transport) *client.ClientWithResponses {
	t.Helper()
	c, err := client.NewClientWithResponses(address,
		client.WithHTTPClient(&http.Client{Transport: transport, Timeout: 5 * time.Second}),
		client.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Host = host
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func edit(headers ...string) client.RequestEditorFn {
	return func(_ context.Context, r *http.Request) error {
		for i := 0; i < len(headers); i += 2 {
			r.Header.Add(headers[i], headers[i+1])
		}
		return nil
	}
}

func TestIR1C01StatusAndPublicWarning(t *testing.T) {
	for _, profile := range []string{"local", "public"} {
		t.Run(profile, func(t *testing.T) {
			f := &fixture{public: profile == "public"}
			c := start(t, f)
			ctx := t.Context()
			hostStatus, err := c.unix.GetOnboardingStatusWithResponse(ctx, nil)
			if err != nil || hostStatus.JSON200 == nil {
				t.Fatalf("Unix status: %v %v", responseStatus(hostStatus), err)
			}
			status, err := c.management.GetAccessWithResponse(ctx, nil, edit("Authorization", "Bearer session", "Origin", origin))
			if err != nil || status.JSON200 == nil {
				t.Fatalf("management status: %v %v", responseStatus(status), err)
			}
			wantPhase := client.OnboardingStatusPhasePending
			if f.public {
				wantPhase = client.OnboardingStatusPhaseReady
			}
			if !reflect.DeepEqual(hostStatus.JSON200.Access, *status.JSON200) || hostStatus.JSON200.Phase != wantPhase ||
				status.JSON200.PublicExposure != f.public || string(status.JSON200.AccessProfile) != profile ||
				!reflect.DeepEqual(status.JSON200.ListenAddresses, []string{"127.0.0.1"}) ||
				len(status.JSON200.ListenPorts) != 1 || status.JSON200.ListenPorts[0] < 1 ||
				status.JSON200.ManagementOrigin != origin || !status.JSON200.LoginRateLimitEnabled ||
				status.HTTPResponse.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("access mismatch: %+v %+v", hostStatus.JSON200, status.JSON200)
			}
			checkWarnings(t, c.management, f)
		})
	}
}

func responseStatus(response interface{ StatusCode() int }) int {
	if reflect.ValueOf(response).IsNil() {
		return 0
	}
	return response.StatusCode()
}

func checkWarnings(t *testing.T, c *client.ClientWithResponses, f *fixture) {
	t.Helper()
	ctx := t.Context()
	started, err := c.StartLoginWithBodyWithResponse(ctx, nil, "application/json", strings.NewReader(login))
	if err != nil || started.JSON200 == nil || started.JSON200.PublicExposure != f.public {
		t.Fatalf("login challenge: status %d, error %v", responseStatus(started), err)
	}
	proof := `{"challengeToken":"` + strings.Repeat("a", 43) + `","totp":"123456"}`
	finished, err := c.FinishLoginWithBodyWithResponse(ctx, nil, "application/json", strings.NewReader(proof))
	if err != nil || finished.JSON200 == nil || finished.JSON200.PublicExposure != f.public {
		t.Fatalf("login verification: status %d, error %v", responseStatus(finished), err)
	}
	// Exercise the token union and operation-bound headers on the generated client.
	confirm := `{"kind":"confirmation","environmentRef":"` + organizationID + `","risk":"sensitive","maxChanges":1}`
	issued, err := c.CreateTokenWithBodyWithResponse(ctx, fixtureID, &client.CreateTokenParams{
		IdempotencyKey: "stable_request_001", CodenameStepUp: strings.Repeat("d", 43),
	}, "application/json", strings.NewReader(confirm), edit("Authorization", "Bearer session"))
	if err != nil || issued.JSON201 == nil || issued.JSON201.PublicExposure != f.public ||
		issued.HTTPResponse.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token issue: status %d, error %v", responseStatus(issued), err)
	}
}

func TestIR1C01ManagementTLS(t *testing.T) {
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certSource.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	certSource.Close()

	path := filepath.Join(t.TempDir(), "api.sock")
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	config := bootstrap.APIConfig{
		ManagementAddress: "127.0.0.1:0", ManagementOrigin: "https://127.0.0.1", BootstrapSocket: path,
		AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "local",
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	api, err := bootstrap.StartAPI(ctx, config, (&fixture{}).dependencies())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer func() {
		transport.CloseIdleConnections()
		cancel()
		if err := api.Wait(); err != nil {
			t.Error(err)
		}
	}()
	c := newClient(t, "https://"+api.ManagementAddress, "127.0.0.1", transport)
	response, err := c.GetAccessWithResponse(t.Context(), nil, edit("Authorization", "Bearer session", "Origin", config.ManagementOrigin))
	if err != nil || response.JSON200 == nil || response.HTTPResponse.TLS == nil || response.JSON200.ManagementTlsTermination != "local" {
		t.Fatalf("management TLS: status %d, error %v", responseStatus(response), err)
	}
}

func TestIR1C01Bootstrap(t *testing.T) {
	f := &fixture{}
	c := start(t, f)
	ctx := t.Context()
	begin, err := c.unix.BootstrapBeginWithBodyWithResponse(ctx, nil, "application/json", strings.NewReader(login), edit("Authorization", "Bearer "+setup))
	if err != nil || begin.JSON200 == nil || !strings.HasPrefix(begin.JSON200.TotpURI, "otpauth:") {
		t.Fatalf("bootstrap begin: status %d, error %v", responseStatus(begin), err)
	}
	body := `{"challengeId":"` + organizationID + `","totp":"123456"}`
	complete, err := c.unix.BootstrapCompleteWithBodyWithResponse(ctx, nil, "application/json", strings.NewReader(body), edit("Authorization", "Bearer "+setup))
	if err != nil || complete.JSON200 == nil {
		t.Fatalf("bootstrap complete: status %d, error %v", responseStatus(complete), err)
	}
	replayed, err := c.unix.BootstrapCompleteWithBodyWithResponse(ctx, nil, "application/json", strings.NewReader(body), edit("Authorization", "Bearer "+setup))
	if err != nil || replayed.StatusCode() != http.StatusConflict {
		t.Fatalf("bootstrap replay: status %d, error %v", responseStatus(replayed), err)
	}
	ready, err := c.unix.GetOnboardingStatusWithResponse(ctx, nil)
	if err != nil || ready.JSON200 == nil || ready.JSON200.Phase != client.OnboardingStatusPhaseReady ||
		!ready.JSON200.Access.AdminMfaConfigured || f.calls.Load() != 2 {
		t.Fatalf("bootstrap readiness: status %d, error %v", responseStatus(ready), err)
	}
}

func TestIR1C01RejectsBeforeEffects(t *testing.T) {
	f := &fixture{}
	c := start(t, f)
	tests := []rejectedRequest{
		{name: "cross origin", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Origin", "https://evil.example", "X-Forwarded-Host", managementHost}, code: errcode.AUTH002},
		{name: "duplicate origin", method: "GET", path: "/api/v1/access", headers: []string{"Origin", origin, "Origin", origin}, code: errcode.AUTH002},
		{name: "unauthenticated", method: "GET", path: "/api/v1/access", code: errcode.AUTH001},
		{name: "duplicate bearer", method: "GET", path: "/api/v1/access", headers: []string{"Authorization", "Bearer session", "Authorization", "Bearer session"}, code: errcode.AUTH001},
		{name: "authorization hides resource", method: "GET", path: "/api/v1/access", headers: []string{"Authorization", "Bearer denied"}, code: errcode.RES001},
		{name: "internal failure is sanitized", method: "GET", path: "/api/v1/access", headers: []string{"Authorization", "Bearer backend-error"}, code: errcode.PLATFORM001},
		{name: "retry after", method: "GET", path: "/api/v1/access", headers: []string{"Authorization", "Bearer busy"}, code: errcode.AUTH004},
		{name: "hidden Unix status", method: "GET", path: "/api/v1/bootstrap/status", code: errcode.RES001},
		{name: "hidden Unix begin", method: "POST", path: "/api/v1/bootstrap/begin", body: "{broken", code: errcode.RES001},
		{name: "hidden Unix complete", method: "POST", path: "/api/v1/bootstrap/complete", body: "{broken", code: errcode.RES001},
		{name: "hidden generated operation", method: "POST", path: "/api/v1/approvals/batch/approve", body: "{broken", code: errcode.RES001},
		{name: "hidden webhook", method: "POST", path: "/api/v1/hooks/github/" + organizationID, body: "{broken", code: errcode.RES001},
		{name: "wrong method", method: "POST", path: "/api/v1/access", code: errcode.RES001},
		{name: "hidden management on Unix", method: "GET", path: "/api/v1/access", unix: true, code: errcode.RES001},
		{name: "Unix cross origin", method: "GET", path: "/api/v1/bootstrap/status", unix: true, headers: []string{"Origin", "null"}, code: errcode.AUTH002},
		{name: "Unix setup requires token", method: "POST", path: "/api/v1/bootstrap/begin", unix: true, body: login, code: errcode.AUTH001},
		{name: "Unix setup token rejected by identity", method: "POST", path: "/api/v1/bootstrap/begin", unix: true, body: login, headers: []string{"Authorization", "Bearer invalid-setup"}, code: errcode.AUTH001},
		{name: "invalid syntax", method: "POST", path: "/api/v1/auth/login", body: "{broken", code: errcode.REQ001},
		{name: "duplicate field", method: "POST", path: "/api/v1/auth/login", body: `{"account":"a","\u0061ccount":"b","password":"a"}`, code: errcode.REQ001},
		{name: "trailing tokens", method: "POST", path: "/api/v1/auth/login", body: login + " true", code: errcode.REQ001},
		{name: "invalid unicode", method: "POST", path: "/api/v1/auth/login", body: `{"account":"a","password":"\uD800"}`, code: errcode.REQ001},
		{name: "unknown field", method: "POST", path: "/api/v1/auth/login", body: `{"account":"a","password":"a","unknown":"sensitive-canary"}`, code: errcode.REQ006},
		{name: "wrong type", method: "POST", path: "/api/v1/auth/login", body: `{"account":"a","password":7}`, code: errcode.REQ006},
		{name: "missing field", method: "POST", path: "/api/v1/auth/login", body: `{"account":"a"}`, code: errcode.REQ006},
		{name: "one-of violated", method: "POST", path: "/api/v1/auth/login/verify", body: `{"challengeToken":"` + strings.Repeat("a", 43) + `","totp":"123456","recoveryCode":"0123456789abcdef"}`, code: errcode.REQ006},
		{name: "unexpected media type", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Content-Type", "text/plain"}, code: errcode.REQ004},
		{name: "unacceptable result", method: "POST", path: "/api/v1/auth/login", body: login, headers: []string{"Accept", "*/*;q=0.5, application/json;q=0"}, code: errcode.REQ005},
		{name: "oversized request", method: "POST", path: "/api/v1/auth/login", body: strings.Repeat("x", (1<<20)+1), code: errcode.REQ003},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := c.management
			if tt.unix {
				target = c.unix
			}
			response := send(t, target, tt)
			defer func() { _ = response.Body.Close() }()
			if tt.name == "retry after" && response.Header.Get("Retry-After") != "3" {
				t.Errorf("incorrect retry delay %q", response.Header.Get("Retry-After"))
			}
			assertProblem(t, response, tt.code)
		})
	}
	if f.calls.Load() != 0 {
		t.Fatalf("rejected requests caused %d effects", f.calls.Load())
	}
}

type rejectedRequest struct {
	name, method, path, body string
	headers                  []string
	unix                     bool
	code                     errcode.Code
}

func send(t *testing.T, target *client.ClientWithResponses, tt rejectedRequest) *http.Response {
	t.Helper()
	concrete := target.ClientInterface.(*client.Client)
	r, err := http.NewRequestWithContext(t.Context(), tt.method, strings.TrimSuffix(concrete.Server, "/")+tt.path, strings.NewReader(tt.body))
	if err != nil {
		t.Fatal(err)
	}
	for _, editor := range concrete.RequestEditors {
		if err := editor(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	r.Header.Set("X-Request-Id", "caller-controlled-id")
	if err := edit(tt.headers...)(t.Context(), r); err != nil {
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

func assertProblem(t *testing.T, response *http.Response, code errcode.Code) {
	t.Helper()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var problem errcode.Problem
	entry, _ := errcode.Lookup(code)
	if err := json.Unmarshal(raw, &problem); err != nil || problem.Code != code || problem.Status != entry.HTTPStatus ||
		response.StatusCode != entry.HTTPStatus || response.Header.Get("Content-Type") != "application/problem+json" ||
		problem.Type != "https://docs.codename.example/problems/"+string(code) || problem.Title == "" || problem.Detail == "" ||
		problem.Retryable != entry.Retryable || validate.UUID(problem.RequestID) != nil ||
		problem.Instance != "urn:uuid:"+problem.RequestID || problem.RequestID != response.Header.Get("X-Request-Id") ||
		strings.Contains(string(raw), "sensitive-") || strings.Contains(string(raw), "caller-controlled-id") {
		t.Fatalf("unexpected Problem response: status %d body %s", response.StatusCode, raw)
	}
	if entry.HTTPStatus == 401 && response.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Error("missing Bearer challenge")
	}
}
