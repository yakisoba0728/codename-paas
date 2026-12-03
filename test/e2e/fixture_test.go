//go:build linux && integration

package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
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
	deps := managementDependencies(os.Getenv("CN_E2E_HUMAN_TOKEN"))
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

func managementDependencies(token string) bootstrap.APIDependencies {
	return bootstrap.APIDependencies{
		ReadAccess: func(context.Context) (bootstrap.AccessState, error) {
			return bootstrap.AccessState{LoginRateLimitEnabled: true}, nil
		},
		Authorize: func(ctx context.Context, auth bootstrap.Authorization) (ports.Principal, error) {
			matches := false
			_ = auth.Bearer.Reveal(func(value []byte) error {
				matches = token != "" && string(value) == token
				return nil
			})
			if matches && auth.Operation == "getAccess" && ports.RequestIDFromContext(ctx) != (ports.RequestID{}) {
				return model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
			}
			return ports.Principal{}, errcode.AUTH001
		},
		StartLogin: func(context.Context, server.LoginInput) (server.MFAChallenge, error) {
			return server.MFAChallenge{}, errcode.AUTH001
		},
		FinishLogin: func(context.Context, server.MFAInput) (server.SessionIssued, error) {
			return server.SessionIssued{}, errcode.AUTH001
		},
		CreateToken: func(context.Context, server.CreateTokenRequestObject) (server.TokenIssued, error) {
			return server.TokenIssued{}, errcode.AUTH002
		},
		BootstrapBegin: func(context.Context, secretvalue.Value, server.BootstrapBegin) (server.BootstrapChallenge, error) {
			return server.BootstrapChallenge{}, errcode.AUTH001
		},
		BootstrapComplete: func(context.Context, secretvalue.Value, server.BootstrapComplete) (server.BootstrapResult, error) {
			return server.BootstrapResult{}, errcode.AUTH001
		},
	}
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
