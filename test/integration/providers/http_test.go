//go:build integration

package providers_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/transport/egress"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected failure (%T): %v", err, err)
	}
}

func secret(t *testing.T, value string) secretvalue.Value {
	t.Helper()
	result := secretvalue.New([]byte(value))
	t.Cleanup(result.Destroy)
	return result
}

func localHTTPS(t *testing.T, host, certificateName string, trust bool, handler http.HandlerFunc) *egress.Client {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.TLS == nil || r.TLS.ServerName != host {
			t.Error("request lacked the approved authority or SNI")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		handler(w, r)
	}))
	cert, roots := serverCertificate(t, certificateName, trust)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)
	address, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected a TCP test listener")
	}
	return egress.TestFixture(host, address.AddrPort(), roots)
}

func serverCertificate(t *testing.T, name string, trust bool) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireOK(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	requireOK(t, err)
	roots := x509.NewCertPool()
	if trust {
		cert, err := x509.ParseCertificate(der)
		requireOK(t, err)
		roots.AddCert(cert)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

type exchange struct {
	method, uri string
	respond     http.HandlerFunc
}

func replay(t *testing.T, host string, steps ...exchange) *egress.Client {
	t.Helper()
	var calls atomic.Int32
	out := localHTTPS(t, host, host, true, func(w http.ResponseWriter, r *http.Request) {
		index := int(calls.Add(1)) - 1
		if index >= len(steps) || r.Method != steps[index].method || r.URL.RequestURI() != steps[index].uri {
			t.Errorf("unexpected provider request at step %d (%s %s)", index, r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		steps[index].respond(w, r)
	})
	t.Cleanup(func() {
		if int(calls.Load()) != len(steps) {
			t.Errorf("provider received %d requests, want %d", calls.Load(), len(steps))
		}
	})
	return out
}

func reply(t *testing.T, w http.ResponseWriter, status int, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Error("could not write provider fixture")
	}
}

func checkBearer(t *testing.T, r *http.Request, credential string) {
	t.Helper()
	if r.Header.Get("Authorization") != "Bearer "+credential {
		t.Error("unexpected provider bearer credential")
	}
}

func loseResponse(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Error("could not sever fixture connection")
		return
	}
	if conn.Close() != nil {
		t.Error("could not close fixture connection")
	}
}

func assertFailure(t *testing.T, err error, status int, retryable, unknown bool, delay time.Duration) {
	t.Helper()
	var failure interface {
		Status() int
		Retryable() bool
		OutcomeUnknown() bool
		RetryAfter() time.Duration
	}
	if !errors.As(err, &failure) || failure.Status() != status || failure.Retryable() != retryable ||
		failure.OutcomeUnknown() != unknown || failure.RetryAfter() != delay {
		t.Fatalf("wrong provider failure classification for status %d (%T)", status, err)
	}
}

func assertNoCanaries(t *testing.T, canaries []string, fields ...any) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	for _, field := range fields {
		logger.Info("provider evidence", "value", field)
		fmt.Fprintf(&logs, "%v %+v %#v\n", field, field, field)
		if encoded, err := json.Marshal(field); err == nil {
			logs.Write(encoded)
		}
	}
	for _, value := range canaries {
		if containsCanary(logs.String(), value) {
			t.Fatal("provider canary or its derivative reached diagnostic output")
		}
	}
}

func containsCanary(output, value string) bool {
	if value == "" {
		return false
	}
	raw := []byte(value)
	digest := sha256.Sum256(raw)
	for _, needle := range []string{value, url.QueryEscape(value), hex.EncodeToString(raw), hex.EncodeToString(digest[:]),
		base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)} {
		if strings.Contains(output, needle) {
			return true
		}
	}
	return false
}

func TestCanaryDetectorEncodedValues(t *testing.T) {
	const value = "fixture /+ÿÿ"
	raw := []byte(value)
	for name, encoded := range map[string]string{
		"form":           url.QueryEscape(value),
		"base64-raw":     base64.RawStdEncoding.EncodeToString(raw),
		"base64-url":     base64.URLEncoding.EncodeToString(raw),
		"base64-url-raw": base64.RawURLEncoding.EncodeToString(raw),
	} {
		t.Run(name, func(t *testing.T) {
			if !containsCanary("client_secret="+encoded, value) {
				t.Fatal("encoded canary went undetected")
			}
		})
	}
	if containsCanary("request succeeded", value) {
		t.Fatal("unrelated output matched the canary")
	}
}
