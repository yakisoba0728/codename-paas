package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestDNSResolverRejectsUnapprovedAddressesAndNetworks(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::ffff:8.8.8.8", "2606:4700:4700::1111%eth0"} {
		t.Run(address, func(t *testing.T) {
			resolver, err := DNSResolver(netip.MustParseAddr(address))
			if !errors.Is(err, errcode.REQ006) || resolver != nil {
				t.Fatalf("DNSResolver(%q) = %v, %v", address, resolver, err)
			}
		})
	}
	resolver, err := DNSResolver(netip.MustParseAddr("8.8.8.8"))
	if err != nil || !resolver.StrictErrors || !resolver.PreferGo {
		t.Fatalf("approved resolver: %v, %v", resolver, err)
	}
	if conn, err := resolver.Dial(t.Context(), "unix", "unused"); conn != nil || !errors.Is(err, errcode.REQ006) {
		t.Fatalf("unexpected unsupported network result: %v, %v", conn, err)
	}
}

func TestScopedRejectsInvalidApprovalBeforeResolving(t *testing.T) {
	client := New()
	client.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("DNS lookup for invalid approval")
		return nil, ErrDestination
	}
	client.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("dial for invalid approval")
		return nil, ErrDestination
	}
	status, header, body, err := Scoped(client, true)(t.Context(), "http://example.com", http.MethodGet, "https://example.com", nil, nil)
	if status != 0 || header != nil || body != nil || !errors.Is(err, ErrDestination) {
		t.Fatalf("scoped request result: status=%d header=%v body=%q error=%v", status, header, body, err)
	}
}

func TestAuthoritativeTXTRequiresAnAbsoluteVerificationName(t *testing.T) {
	resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("invalid verification name attempted a DNS query")
		return nil, ErrDestination
	}}
	for _, name := range []string{"app.example.test.", "_codename-verify.app.example.test", "_codename-verify.test."} {
		if records, err := (AuthoritativeTXT{Recursive: resolver}).LookupTXT(t.Context(), name); !errors.Is(err, errcode.ROUTE002) || records != nil {
			t.Fatalf("verification %s: records=%v error=%v", name, records, err)
		}
	}
	if _, err := (AuthoritativeTXT{}).LookupTXT(t.Context(), "_codename-verify.app.example.test."); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("absent resolver error=%v", err)
	}
}

func TestLoopbackDialRequiresBothAddressesToBeLocal(t *testing.T) {
	local := netip.MustParseAddr("127.0.0.1")
	remote := netip.MustParseAddr("192.0.2.10")
	for _, pair := range [][2]netip.Addr{{local, remote}, {remote, local}} {
		conn, err := DialLoopback(t.Context(), pair[0], netip.AddrPortFrom(pair[1], 8080))
		if conn != nil {
			_ = conn.Close()
		}
		var denied *net.AddrError
		if conn != nil || !errors.As(err, &denied) {
			t.Fatalf("loopback dial source=%s target=%s error=%v", pair[0], pair[1], err)
		}
	}
}
