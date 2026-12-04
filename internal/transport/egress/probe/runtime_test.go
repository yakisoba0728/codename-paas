package probe

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestCloudflaredReadinessAcceptsOnlyLoopbackAndDoesNotRedirect(t *testing.T) {
	if _, err := CloudflaredConnectorID(t.Context(), netip.MustParseAddrPort("192.0.2.10:8080")); !errors.Is(err, errcode.TUN001) {
		t.Fatalf("non-loopback readiness error = %v", err)
	}
	for _, check := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"ready", http.StatusOK, `{"connectorId":"connector-42"}`, "connector-42"},
		{"malformed body", http.StatusOK, `{"connectorId":`, ""},
		{"redirect", http.StatusFound, `{"connectorId":"connector-42"}`, ""},
	} {
		t.Run(check.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != "/ready" {
					t.Errorf("unexpected readiness request: %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Location", "/other")
				w.WriteHeader(check.status)
				_, _ = fmt.Fprint(w, check.body)
			}))
			t.Cleanup(server.Close)
			endpoint, err := netip.ParseAddrPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			connector, err := CloudflaredConnectorID(t.Context(), endpoint)
			var expectedErr error
			if check.want == "" {
				expectedErr = errcode.TUN001
			}
			if !errors.Is(err, expectedErr) || connector != check.want || requests.Load() != 1 {
				t.Fatalf("connector=%q requests=%d error=%v", connector, requests.Load(), err)
			}
		})
	}
}

func TestRuntimeProbeRejectsMalformedAndUnapprovedArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"invalid-address", "/ready", "200", "299"},
		{"10.0.0.2:8080", "/ready", "299", "200"},
		{"10.0.0.2:8080", "//invalid", "200", "299"},
		{"127.0.0.1:8080", "", "", ""},
	} {
		if err := RunRuntime(t.Context(), args); !errors.Is(err, ErrDestination) {
			t.Fatalf("runtime probe args=%v error=%v, want denial", args, err)
		}
	}
}
