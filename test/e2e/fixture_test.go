//go:build linux && integration

package e2e

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

func fixtureDir(t *testing.T) string {
	t.Helper()
	path := os.Getenv("CN_E2E_FIXTURE")
	if path == "" {
		t.Skip("start process fixtures via make test-e2e")
	}
	return path
}

func fixtureContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := signal.NotifyContext(t.Context(), testkit.TerminationSignal, os.Interrupt)
	t.Cleanup(cancel)
	return ctx
}

// require fails the test on err. The error is shown redacted: an error can quote what it failed to read.
func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(redacted(err.Error()))
	}
}

func TestServeManagement(t *testing.T) {
	dir := fixtureDir(t)
	ctx := fixtureContext(t)
	source := httptest.NewTLSServer(http.NotFoundHandler())
	cert := source.TLS.Certificates[0]
	source.Close()
	require(t, os.WriteFile(filepath.Join(dir, "ca.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600))
	config := bootstrap.APIConfig{
		BootstrapSocket: filepath.Join(dir, "setup.sock"), AccessProfile: "local",
		IsolationProfile: "standard", TLSTermination: "local",
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	deps := managementDependencies(t)
	for range 3 {
		// The strict Host boundary needs the selected origin before StartAPI opens the listener.
		reserved, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
		require(t, err)
		config.ManagementAddress = reserved.Addr().String()
		config.ManagementOrigin = "https://" + config.ManagementAddress
		require(t, reserved.Close())
		api, err := bootstrap.StartAPI(ctx, config, deps)
		if testkit.AddressInUse(err) {
			continue
		}
		require(t, err)
		fmt.Println(api.ManagementAddress)
		require(t, api.Wait())
		return
	}
	t.Fatal("management fixture could not acquire a loopback port")
}

// Seed only the human session and read-only AI grant needed by the real REST and MCP authorization paths.
func managementDependencies(t *testing.T) bootstrap.APIDependencies {
	t.Helper()
	now := time.Now()
	installation, org := work.ID{1}, work.ID{2}
	user := identity.User{ID: model.SubjectID{3}, CredentialGeneration: 1}
	var material [32]byte
	_, err := rand.Read(material[:])
	require(t, err)
	key := secretvalue.New(material[:])
	defer key.Destroy()
	defer clear(material[:])
	macKey := managementDigest(material[:], "codename/identity/mac/v1", installation[:])
	defer clear(macKey[:])
	store := managementIdentity{
		user: user,
		session: identity.Session{
			HumanSession:         ports.HumanSession{ID: work.ID{4}, Subject: user.ID, ExpiresAt: now.Add(time.Hour)},
			MAC:                  managementCredentialMAC(t, macKey, "CN_E2E_HUMAN_TOKEN", "cdn_session_"),
			CredentialGeneration: 1, TrustGeneration: 1, LastSeenAt: now,
		},
		token: identity.TokenRecord{
			TokenSpec: identity.TokenSpec{
				Kind: identity.TokenAI, Scope: model.ScopeRef{InstallationID: installation, OrganizationID: org},
				Permissions: []string{"organizations:read"}, Toolsets: []string{"read"}, Risk: model.RiskRead,
			},
			ID: work.ID{5}, Issuer: user.ID, ExpiresAt: now.Add(time.Hour),
			MAC:                  managementCredentialMAC(t, macKey, "CN_E2E_AI_TOKEN", "cdn_ai_"),
			CredentialGeneration: 1, TrustGeneration: 1,
		},
	}
	service, err := identity.New(store, testkit.NewClock(now), id.Random{}, installation, key)
	require(t, err)
	return rest.IdentityDependencies(service, managementIdentityBackend{}, model.InstallAction{},
		func(context.Context) (bootstrap.AccessState, error) {
			return bootstrap.AccessState{LoginRateLimitEnabled: true}, nil
		})
}

// Match the identity store's persisted MAC format for synthetic credentials.
func managementCredentialMAC(t *testing.T, key work.Digest, env, prefix string) work.Digest {
	t.Helper()
	encoded, ok := strings.CutPrefix(os.Getenv(env), prefix)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(raw)
	if !ok || err != nil || len(raw) != 32 {
		t.Fatalf("invalid synthetic management credential in %s", env)
	}
	return managementDigest(key[:], "codename/identity/v1/"+prefix, raw)
}

func managementDigest(key []byte, purpose string, value []byte) work.Digest {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(purpose))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = mac.Write(size[:])
	_, _ = mac.Write(value)
	var result work.Digest
	mac.Sum(result[:0])
	return result
}

type managementIdentity struct {
	identity.Store
	identity.Rows
	user    identity.User
	session identity.Session
	token   identity.TokenRecord
}

func (s managementIdentity) InIdentityTx(ctx context.Context, _ work.ID, read func(context.Context, identity.Rows) error) error {
	if ports.RequestIDFromContext(ctx) == (ports.RequestID{}) {
		return errcode.AUTH001
	}
	return read(ctx, s)
}

func (s managementIdentity) TrustGeneration(context.Context) (work.Generation, error) {
	return 1, nil
}

func (s managementIdentity) User(_ context.Context, id model.SubjectID) (identity.User, error) {
	if id == s.user.ID {
		return s.user, nil
	}
	return identity.User{}, nil
}

func (s managementIdentity) SessionByMAC(_ context.Context, mac work.Digest) (identity.Session, error) {
	if hmac.Equal(mac[:], s.session.MAC[:]) {
		return s.session, nil
	}
	return identity.Session{}, nil
}

func (s managementIdentity) TokenByMAC(_ context.Context, mac work.Digest) (identity.TokenRecord, error) {
	if hmac.Equal(mac[:], s.token.MAC[:]) {
		return s.token, nil
	}
	return identity.TokenRecord{}, nil
}

type managementIdentityBackend struct {
	rest.IdentityBackend
}

func (managementIdentityBackend) WithSession(ctx context.Context, _ ports.HumanSession) context.Context {
	return ctx
}

func (managementIdentityBackend) CountAIRequest(context.Context, model.TenantScope, model.Action, ports.RequestBudget) error {
	return nil
}

func readCommands(t *testing.T, handle func([]byte) any) {
	t.Helper()
	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		require(t, encoder.Encode(handle(scanner.Bytes())))
	}
	require(t, scanner.Err())
}

func probeClient(t *testing.T) *http.Client {
	t.Helper()
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
