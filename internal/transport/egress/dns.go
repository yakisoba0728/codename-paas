package egress

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/outbound"
)

// DNSResolver uses an installation-approved resolver or authoritative server.
// The query name can never select the socket destination.
func DNSResolver(server netip.Addr) (*net.Resolver, error) {
	if !outbound.PublicEgressIP(server) || server.Is4In6() || server.Zone() != "" {
		return nil, errcode.REQ006
	}
	address := netip.AddrPortFrom(server, 53).String()
	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "udp" && network != "tcp" {
			return nil, errcode.REQ006
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
	}}, nil
}
