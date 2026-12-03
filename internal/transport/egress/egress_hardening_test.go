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
