package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalRouteProbeKeepsVirtualHostAndDoesNotFollowRedirect(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Host != "app.example.test" || req.URL.Path != "/" {
			t.Errorf("잘못된 대상: %s %s", req.Host, req.URL.Path)
		}
		w.Header().Set("X-Revision", "expected")
		http.Redirect(w, req, "/other", http.StatusFound)
	}))
	defer server.Close()
	endpoint, err := netip.ParseAddrPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	status, revision, err := LocalRoute(t.Context(), endpoint, "app.example.test", "X-Revision")
	if err != nil || status != http.StatusFound || revision != "expected" || calls.Load() != 1 {
		t.Fatalf("결과: HTTP=%d, 리비전=%s, 요청=%d, 오류=%v", status, revision, calls.Load(), err)
	}
	if _, _, err := LocalRoute(t.Context(), endpoint, "127.0.0.1", "X-Revision"); err == nil {
		t.Fatal("IP를 가상 호스트로 수락")
	}
	if _, err := PrivateHTTP(t.Context(), endpoint, "/"); err == nil {
		t.Fatal("로컬 리스너를 백엔드 대상으로 수락")
	}
}

func TestPrivateProbesPinDestination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/ready" {
			t.Errorf("탐침 경로: %s", req.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	endpoint := netip.MustParseAddrPort("10.0.2.1:8080")
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != endpoint.String() || network != "tcp" {
			t.Errorf("고정 연결 대상: %s %s", network, address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	if status, err := privateHTTP(t.Context(), endpoint, "/ready", dial); err != nil || status != http.StatusNotFound {
		t.Fatalf("사설 HTTP 탐침: %d, %v", status, err)
	}
	if err := privateTCP(t.Context(), endpoint, dial); err != nil {
		t.Fatal(err)
	}
	if err := PrivateTCP(t.Context(), netip.MustParseAddrPort("100.100.100.200:8080")); !errors.Is(err, ErrDestination) {
		t.Fatalf("메타데이터 TCP 대상 수락: %v", err)
	}
	if _, err := publicHTTPS(t.Context(), "app.example.test", "//other", nil, dial); !errors.Is(err, ErrDestination) {
		t.Fatalf("정규화되지 않은 경로: %v", err)
	}
}

func TestPublicHTTPSRejectsMixedAnswersWithoutDialing(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	public := netip.MustParseAddr("8.8.8.8")
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "app.example.test." {
			t.Errorf("DNS 질의: %s %s", network, host)
		}
		return []netip.Addr{public, loopback}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("혼합 DNS 응답에서 연결 시도")
		return nil, ErrDestination
	}
	if _, err := publicHTTPS(t.Context(), "app.example.test", "/", lookup, dial); !errors.Is(err, ErrDestination) {
		t.Fatalf("혼합 DNS 응답 수락: %v", err)
	}
	if _, err := PublicHTTPS(t.Context(), "127.0.0.1", "/"); !errors.Is(err, ErrDestination) {
		t.Fatalf("루프백을 공개 HTTPS 호스트로 수락: %v", err)
	}
}

func TestDialPublicTriesValidatedAddressesOnly(t *testing.T) {
	first, second := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")
	local, remote := net.Pipe()
	defer func() { _ = local.Close(); _ = remote.Close() }()
	unreachable := errors.New("unreachable")
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		switch address {
		case "8.8.8.8:443":
			return nil, unreachable
		case "1.1.1.1:443":
			return local, nil
		default:
			t.Errorf("예상하지 않은 대상 %s %s", network, address)
			return nil, ErrDestination
		}
	}
	if received, err := DialPublic(t.Context(), dial, "tcp", "443", []netip.Addr{first, second}); err != nil || received != local {
		t.Fatalf("두 번째 승인 주소 연결: %v, %v", received, err)
	}
	if _, err := DialPublic(t.Context(), dial, "tcp", "443", nil); !errors.Is(err, ErrDestination) {
		t.Fatalf("빈 DNS 응답: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := DialPublic(ctx, dial, "tcp", "443", []netip.Addr{first, second}); !errors.Is(err, unreachable) {
		t.Fatalf("취소 뒤 다음 사설 대상 연결: %v", err)
	}
}

func TestLocalTLSRoutePinsListenerAndVerifiesSNI(t *testing.T) {
	var name atomic.Value
	name.Store("")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("an untrusted TLS server received an HTTP request")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name.Store(hello.ServerName)
			return nil, nil
		},
	}
	server.StartTLS()
	defer server.Close()
	endpoint := netip.MustParseAddrPort(server.Listener.Addr().String())
	if _, _, err := LocalTLSRoute(t.Context(), endpoint, "app.example.test", "X-Revision"); err == nil {
		t.Fatal("TLS probe trusted a test certificate outside its trust store")
	}
	if got := name.Load().(string); got != "app.example.test" {
		t.Fatalf("TLS probe sent the wrong SNI: %q", got)
	}
	if _, _, err := LocalTLSRoute(t.Context(), netip.MustParseAddrPort("192.0.2.10:443"), "app.example.test", "X-Revision"); !errors.Is(err, ErrDestination) {
		t.Fatalf("non-loopback TLS endpoint was allowed: %v", err)
	}
}

func TestLocalTraefikRevisionUsesProviderState(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/http/routers" {
			t.Errorf("unexpected status path %q", request.URL.Path)
		}
		_, _ = fmt.Fprintf(response, "[{\"name\":\"route-fixture@file\",\"rule\":\"Host(%sapp.example.test%s)\",\"service\":\"route-fixture-%s\",\"status\":\"enabled\"}]", "`", "`", revision)
	}))
	t.Cleanup(server.Close)
	endpoint, err := netip.ParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := LocalTraefikRevision(t.Context(), endpoint, "app.example.test"); got != revision || err != nil {
		t.Fatalf("provider state = %q: %v", got, err)
	}
	if got, err := LocalTraefikRevision(t.Context(), endpoint, "unpublished.example.test"); got != "" || err != nil {
		t.Fatalf("unpublished host provider state = %q: %v", got, err)
	}
	if _, err := LocalTraefikRevision(t.Context(), netip.MustParseAddrPort("192.0.2.1:8080"), "app.example.test"); !errors.Is(err, ErrDestination) {
		t.Fatalf("non-loopback status endpoint = %v", err)
	}
}

func TestTraefikRouteRejectsProviderChangeDuringHTTP200(t *testing.T) {
	loaded := "previous"
	status, revision, err := TraefikRoute(func() (string, error) {
		return loaded, nil
	}, func() (int, error) {
		loaded = "candidate"
		return http.StatusOK, nil
	})
	if err != nil || status != http.StatusOK || revision != "" {
		t.Fatalf("old HTTP response was attributed to the candidate revision: %d %q %v", status, revision, err)
	}
}

func TestLocalTraefikBackendsRequiresTheSameRevisionAcrossTheRead(t *testing.T) {
	const host, route = "app.example.test", "route-fixture"
	const revision = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const replacement = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const backend = "http://192.0.2.8:8080"
	name := route + "-" + revision + "@file"
	for _, tc := range []struct {
		name          string
		serviceName   string
		serviceStatus int
		changed       bool
		backends      []string
		want          error
	}{
		{"stable revision", name, http.StatusOK, false, []string{backend}, nil},
		{"changed revision", name, http.StatusOK, true, nil, ErrDestination},
		{"different service", "foreign@file", http.StatusOK, false, nil, ErrDestination},
		{"unavailable service", name, http.StatusServiceUnavailable, false, nil, ErrDestination},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var observed atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/http/routers":
					loaded := revision
					if observed.Add(1) > 1 && tc.changed {
						loaded = replacement
					}
					_, _ = fmt.Fprintf(w, `[{"name":%q,"rule":%q,"service":%q,"status":"enabled"}]`,
						route+"@file", "Host(`"+host+"`)", route+"-"+loaded)
				case "/api/http/services/" + name:
					w.WriteHeader(tc.serviceStatus)
					_, _ = fmt.Fprintf(w, `{"name":%q,"status":"enabled","loadBalancer":{"servers":[{"url":%q}]}}`, tc.serviceName, backend)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			endpoint, err := netip.ParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			backends, err := LocalTraefikBackends(t.Context(), endpoint, host, route, revision)
			if !errors.Is(err, tc.want) || !slices.Equal(backends, tc.backends) {
				t.Fatalf("backends = %v, %v; want %v, %v", backends, err, tc.backends, tc.want)
			}
		})
	}
}

func TestServedCertificateNeedsAVerifiedChainForTheHost(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf"), NotAfter: time.Unix(2000, 0)}
	verified := &tls.ConnectionState{ServerName: "app.example.test", PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf}}}
	got := servedCertificate(verified, "app.example.test")
	if got == nil || got.LeafSHA256 != sha256.Sum256(leaf.Raw) || !got.NotAfter.Equal(leaf.NotAfter) || got.ServerName != "app.example.test" {
		t.Fatalf("served certificate = %+v", got)
	}
	unverified := *verified
	unverified.VerifiedChains = nil
	for name, state := range map[string]*tls.ConnectionState{"plain": nil, "unverified": &unverified, "other name": verified} {
		host := "app.example.test"
		if name == "other name" {
			host = "other.example.test"
		}
		if servedCertificate(state, host) != nil {
			t.Errorf("%s: reported a leaf no handshake verified for the host", name)
		}
	}
}
