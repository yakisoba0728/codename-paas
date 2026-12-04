package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func approved(t *testing.T, scope string) ApprovedDestination {
	t.Helper()
	destination, err := ApproveDestination(scope)
	if err != nil {
		t.Fatal(err)
	}
	return destination
}

func TestSecurity_PreDNS(t *testing.T) {
	var queries int
	client := New()
	client.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		queries++
		return nil, errors.New("unexpected lookup")
	}
	destination := approved(t, "https://example.com/api")
	for _, raw := range []string{
		"http://example.com/api", "https://example.com:444/api", "https://user@example.com/api",
		"https://example.org/api", "https://127.0.0.1/api", "https://[::1]/api",
		"https://[::ffff:127.0.0.1]/api", "https://[fe80::1%25eth0]/api",
		"https://169.254.169.254/api", "https://168.63.129.16/api",
		"https://example.com/api2", "https://example.com/api/../other",
		"https://example.com/api/%2e%2e/other", "https://example.com/api/%2F",
		"https://example.com/api/%252f", "https://example.com/api/%5c", "https://example.com/api#fragment",
		"https://example.com:/api", "https://example.com:0443/api", "https://%zz/api",
	} {
		_, err := client.Do(t.Context(), destination, BoundedRequest{Method: http.MethodGet, URL: raw})
		if !errors.Is(err, ErrDestination) || !errors.Is(err, errcode.REQ006) {
			t.Errorf("accepted %q: %v", raw, err)
		}
	}
	for _, scope := range []string{
		"https://example.com/api?", "https://example.com/api?q=s", "https://local/api", "https://uni_cod.example/",
		"https://127.0.0.1./", "https://169.254.169.254./", "https://127.1/", "https://0177.0.0.1/", "https://0x7f.0.0.1/",
		"https://127.0.0.0x1/",
	} {
		if _, err := ApproveDestination(scope); !errors.Is(err, ErrDestination) {
			t.Errorf("accepted approval %q: %v", scope, err)
		}
	}
	if queries != 0 {
		t.Fatalf("%d DNS lookups before approval", queries)
	}
}

func TestSecurity_DNSAddresses(t *testing.T) {
	publicIP := netip.MustParseAddr("8.8.8.8")
	for _, address := range []string{
		"0.0.0.1", "10.0.0.1", "100.100.100.200", "127.0.0.1", "169.254.169.254", "172.16.0.1",
		"192.0.0.170", "192.168.0.1", "192.88.99.1", "198.18.0.1", "203.0.113.1", "224.0.0.1",
		"240.0.0.1", "::", "::1", "::ffff:10.0.0.1", "fd00:ec2::254", "fe80::1", "64:ff9b::a00:1",
		"2001::1", "2001:db8::1", "2002:a00:100::1", "3fff::1",
	} {
		t.Run(address, func(t *testing.T) {
			client := New()
			client.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{publicIP, netip.MustParseAddr(address)}, nil
			}
			client.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Error("dialed before validating all DNS answers")
				return nil, ErrDestination
			}
			destination := approved(t, "https://example.com")
			_, err := client.dialApproved(t.Context(), destination, "tcp", destination.Address())
			if !errors.Is(err, ErrDestination) {
				t.Fatalf("blocked DNS address: %v", err)
			}
		})
	}
}

func TestSecurity_DialPinsLiteral(t *testing.T) {
	client := New()
	destination := approved(t, "https://example.com:8443")
	client.lookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "example.com." {
			t.Errorf("unqualified DNS query %q %q", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("8.8.8.8")}, nil
	}
	var addresses []string
	unreachable := errors.New("test connection refused")
	client.dial = func(_ context.Context, _ string, addr string) (net.Conn, error) {
		addresses = append(addresses, addr)
		return nil, unreachable
	}
	if _, err := client.dialApproved(t.Context(), destination, "tcp", "other.example:8443"); !errors.Is(err, ErrDestination) {
		t.Errorf("wrong dial address: %v", err)
	}
	if _, err := client.dialApproved(t.Context(), destination, "tcp", destination.Address()); !errors.Is(err, unreachable) {
		t.Errorf("pinned dial: %v", err)
	}
	if got := strings.Join(addresses, " "); got != "[2606:4700:4700::1111]:8443 8.8.8.8:8443" {
		t.Fatalf("dial arguments %q", got)
	}
	literal := approved(t, "https://[2606:4700:4700::1111]/")
	if got, err := client.resolve(t.Context(), literal.Host()); err != nil || len(got) != 1 || got[0].String() != literal.Host() {
		t.Fatalf("literal result %v, %v", got, err)
	}
}

func serverClient(t *testing.T, routes map[string]http.HandlerFunc) *Client {
	t.Helper()
	mux := http.NewServeMux()
	for route, handler := range routes {
		mux.HandleFunc(route, handler)
	}
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := New()
	client.roots = roots
	client.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	client.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return client
}

func redirectTo(target string, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, status) }
}

func TestSecurity_RedirectAndRebinding(t *testing.T) {
	var received atomic.Int32
	client := serverClient(t, map[string]http.HandlerFunc{
		"/api/cross":     redirectTo("https://other.example/api/final", http.StatusFound),
		"/api/path":      redirectTo("/private/final", http.StatusFound),
		"/api/downgrade": redirectTo("http://example.com/api/final", http.StatusFound),
		"/api/link":      redirectTo("/api/final", http.StatusFound),
		"/api/replay":    redirectTo("/api/final", http.StatusTemporaryRedirect),
		"/api/loop":      redirectTo("/api/loop", http.StatusFound),
		"/api/final": func(w http.ResponseWriter, r *http.Request) {
			received.Add(1)
			if r.Referer() != "" || r.Header.Get("Authorization") != "Bearer fixture" || r.TLS.ServerName != "example.com" {
				t.Error("unexpected redirect headers or TLS name")
			}
			_, _ = io.WriteString(w, "ok")
		},
	})
	destination := approved(t, "https://EXAMPLE.COM./api/")
	for _, tc := range []struct{ path, method string }{
		{"cross", http.MethodGet}, {"path", http.MethodGet}, {"downgrade", http.MethodGet},
		{"replay", http.MethodPost}, {"loop", http.MethodGet},
	} {
		_, err := client.Do(t.Context(), destination, BoundedRequest{Method: tc.method, URL: "https://example.com/api/" + tc.path, FollowRedirects: true})
		if !errors.Is(err, ErrDestination) {
			t.Errorf("redirect %s: %v", tc.path, err)
		}
	}
	if received.Load() != 0 {
		t.Fatal("denied redirect reached a destination")
	}
	request := BoundedRequest{Method: http.MethodGet, URL: "https://example.com/api/link?key=fixture", FollowRedirects: true, Header: http.Header{"Authorization": {"Bearer fixture"}}}
	response, err := client.Do(t.Context(), destination, request)
	if err != nil || response.Status != http.StatusOK || string(response.Body) != "ok" || received.Load() != 1 {
		t.Fatalf("same-origin redirect: %+v, %v", response, err)
	}
	var dnsCalls atomic.Int32
	lookup := client.lookup
	client.lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if dnsCalls.Add(1) == 2 {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return lookup(ctx, network, host)
	}
	if _, err := client.Do(t.Context(), destination, request); !errors.Is(err, ErrDestination) || received.Load() != 1 {
		t.Fatalf("rebinding changed destination: %v", err)
	}
}

func TestSecurity_CallLimits(t *testing.T) {
	client := serverClient(t, map[string]http.HandlerFunc{
		"/content-length": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprint(maxBody+1))
			w.WriteHeader(http.StatusOK)
		},
		"/chunked": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat("x", maxBody+1))
		},
		"/headers": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Large", strings.Repeat("x", maxHeaders+1))
		},
		"/wait": func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		},
	})
	destination := approved(t, "https://example.com")
	for _, route := range []string{"content-length", "chunked", "headers"} {
		response, err := client.Do(t.Context(), destination, BoundedRequest{Method: http.MethodGet, URL: "https://example.com/" + route})
		if !errors.Is(err, errcode.PROVIDER002) || (route != "headers" && !errors.Is(err, ErrResponseSize)) {
			t.Errorf("%s: %v", route, err)
		}
		if route != "headers" && (response.Status != http.StatusOK || len(response.Body) != 0) {
			t.Errorf("%s: oversized response returned status %d and %d body bytes", route, response.Status, len(response.Body))
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := client.Do(ctx, destination, BoundedRequest{Method: http.MethodGet, URL: "https://example.com/wait"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("call deadline: %v", err)
	}
}

func TestSecurity_RequestBounds(t *testing.T) {
	destination := approved(t, "https://example.com")
	for _, request := range []BoundedRequest{
		{Method: http.MethodConnect},
		{Method: http.MethodPost, Body: make([]byte, maxBody+1)},
		{Method: http.MethodGet, Header: http.Header{"hOsT": {"override.example"}}},
		{Method: http.MethodGet, Header: http.Header{"X-Test": {"a\r\nAuthorization: b"}}},
		{Method: http.MethodGet, Header: http.Header{"X-Test": {strings.Repeat("x", maxHeaders+1)}}},
		{Method: http.MethodGet, Limit: -1},
		{Method: http.MethodGet, Limit: maxDownload + 1},
	} {
		request.URL = "https://example.com/"
		_, err := New().Do(t.Context(), destination, request)
		if !errors.Is(err, ErrRequest) {
			t.Errorf("invalid request sent: %v", err)
		}
	}
}

func TestSecurity_TLSIdentity(t *testing.T) {
	client := serverClient(t, map[string]http.HandlerFunc{
		"/": func(_ http.ResponseWriter, _ *http.Request) { t.Error("unverified TLS reached server handler") },
	})
	for _, tc := range []struct {
		host  string
		roots *x509.CertPool
	}{
		{"wrong.example", client.roots},
		{"example.com", x509.NewCertPool()},
	} {
		client.roots = tc.roots
		origin := "https://" + tc.host
		_, err := client.Do(t.Context(), approved(t, origin), BoundedRequest{
			Method: http.MethodGet, URL: origin + "/?token=fixture-private-url",
		})
		// TLS may reject the name before checking trust; both require a certificate error.
		var certErr *tls.CertificateVerificationError
		if !errors.Is(err, errcode.PROVIDER002) || !errors.As(err, &certErr) || strings.Contains(fmt.Sprint(err), "fixture-private-url") {
			t.Errorf("TLS identity rejection: %v", err)
		}
	}
}

func TestRequestRejectsRedirectsByDefault(t *testing.T) {
	client := serverClient(t, map[string]http.HandlerFunc{
		"/api/same":  redirectTo("/api/final", http.StatusFound),
		"/api/cross": redirectTo("https://other.example/api/final", http.StatusTemporaryRedirect),
		"/api/final": func(w http.ResponseWriter, _ *http.Request) {
			t.Error("redirect target received a request")
			w.WriteHeader(http.StatusNoContent)
		},
	})
	destination := approved(t, "https://example.com/api")
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/same", http.StatusFound},
		{http.MethodHead, "/same", http.StatusFound},
		{http.MethodPost, "/same", http.StatusFound},
		{http.MethodGet, "/cross", http.StatusTemporaryRedirect},
	} {
		request := BoundedRequest{
			Method: tc.method, URL: "https://example.com/api" + tc.path,
			Header: http.Header{"Authorization": {"Bearer fixture"}},
		}
		response, err := client.Do(t.Context(), destination, request)
		if err != nil || response.Status != tc.status {
			t.Errorf("blocked %s %s: status %d, error %v", tc.method, tc.path, response.Status, err)
		}
	}
}

func TestCanonicalAuthorityOnWire(t *testing.T) {
	for _, tc := range []struct{ input, host, dial string }{
		{"https://EXAMPLE.COM.:443/api", "example.com", "8.8.8.8:443"},
		{"https://example.com:9000/api", "example.com:9000", "8.8.8.8:9000"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			client := serverClient(t, map[string]http.HandlerFunc{
				"/api": func(w http.ResponseWriter, r *http.Request) {
					if r.Host != tc.host {
						t.Errorf("wire Host = %q, want %q", r.Host, tc.host)
					}
					w.WriteHeader(http.StatusNoContent)
				},
			})
			dial := client.dial
			client.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != tc.dial {
					t.Errorf("pinned dial address = %q, want %q", addr, tc.dial)
				}
				return dial(ctx, network, addr)
			}
			response, err := client.Do(t.Context(), approved(t, tc.input), BoundedRequest{Method: http.MethodGet, URL: tc.input})
			if err != nil || response.Status != http.StatusNoContent {
				t.Fatalf("egress status %d: %v", response.Status, err)
			}
		})
	}
}
