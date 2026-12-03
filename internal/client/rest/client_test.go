package rest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const canary = "cdn_ai_fixture-canary"

func certificatePEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func unrelatedCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return certificatePEM(&x509.Certificate{Raw: der})
}

func TestTLSUsesOnlyPinnedRoots(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	credential := secretvalue.New([]byte(canary))
	defer credential.Destroy()
	for _, tt := range []struct {
		name   string
		ca     []byte
		reject bool
	}{
		{"pin", certificatePEM(server.Certificate()), false},
		{"wrong CA", unrelatedCA(t), true},
		{"system trust", nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api, closeIdle, err := New(Options{Server: server.URL, CAPEM: tt.ca, Credential: credential})
			if err != nil {
				t.Fatal(err)
			}
			defer closeIdle()
			response, err := api.GetAccess(t.Context(), nil)
			if response != nil {
				_ = response.Body.Close()
			}
			switch {
			case tt.reject && !errors.Is(err, ErrConnection):
				t.Fatalf("expected TLS rejection, got %v", err)
			case !tt.reject && (err != nil || response.StatusCode != http.StatusNoContent):
				t.Fatalf("pinned request failed, error %v", err)
			}
		})
	}
	if calls.Load() != 1 {
		t.Fatal("untrusted server received a request")
	}
	for _, ca := range [][]byte{make([]byte, 0), []byte("invalid PEM")} {
		if _, _, err := New(Options{Server: server.URL, CAPEM: ca}); !errors.Is(err, ErrCA) {
			t.Fatalf("invalid bundle accepted: %v", err)
		}
	}
}

func TestRetriesOnlyReadsAndPropagatesIdentity(t *testing.T) {
	credential := secretvalue.New([]byte(canary))
	defer credential.Destroy()
	requestID, err := work.ParseID("00000000-0000-4000-8000-000000000042")
	if err != nil {
		t.Fatal(err)
	}
	var reads, writes atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(RequestIDHeader) != requestID.String() ||
			r.Header.Get("Authorization") != "Bearer "+canary ||
			r.Header.Get("Accept") != "application/json" || r.Header.Get("Accept-Language") != "ko" {
			t.Error("management headers missing")
		}
		if r.Method == http.MethodGet && reads.Add(1) == 2 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost {
			writes.Add(1)
		}
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client, closeIdle, err := New(Options{
		Server: server.URL, CAPEM: certificatePEM(server.Certificate()), Credential: credential,
		Accept: "application/json", Language: "ko",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeIdle()
	ctx := WithRequestID(t.Context(), requestID)
	get, err := client.GetAccess(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = get.Body.Close()
	if get.StatusCode != http.StatusNoContent || get.Request.Header.Get("Authorization") != "" {
		t.Fatal("read retry failed or response exposed outbound authorization")
	}
	post, err := client.StartLoginWithBody(ctx, nil, "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	_ = post.Body.Close()
	if post.StatusCode != http.StatusServiceUnavailable || reads.Load() != 2 || writes.Load() != 1 {
		t.Fatal("unexpected request replay")
	}
}

func TestCredentialsStayAtConfiguredOrigin(t *testing.T) {
	var otherCalls atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	credential := secretvalue.New([]byte(canary))
	defer credential.Destroy()
	client, closeIdle, err := New(Options{Server: server.URL, CAPEM: certificatePEM(server.Certificate()), Credential: credential})
	if err != nil {
		t.Fatal(err)
	}
	defer closeIdle()
	response, err := client.GetAccess(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatal("redirect should stay with caller")
	}
	response, err = client.GetAccess(t.Context(), nil, func(_ context.Context, request *http.Request) error {
		request.URL.Host = strings.TrimPrefix(other.URL, "https://")
		return nil
	})
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, ErrOrigin) || otherCalls.Load() != 0 {
		t.Fatal("request reached another origin")
	}
}

func TestUnixSocketUsesBootstrapOrigin(t *testing.T) {
	dir, err := os.MkdirTemp("", "cn-r6d-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	listen := net.ListenConfig{}
	listener, err := listen.Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Skipf("Unix sockets unavailable: %v", err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/bootstrap/status" || r.Host != "unix.invalid" || r.TLS != nil {
			t.Error("invalid bootstrap request")
		}
		_, _ = io.WriteString(w, "connected")
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.Start()
	defer server.Close()
	client, closeIdle, err := New(Options{Server: "unix://" + socket})
	if err != nil {
		t.Fatal(err)
	}
	defer closeIdle()
	response, err := client.GetOnboardingStatus(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err != nil || string(data) != "connected" {
		t.Fatal("Unix bootstrap response did not arrive")
	}
}
