//go:build integration

package egress

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
)

// TestFixture keeps URL validation, TLS and redirect handling in Client while
// mapping a single approved resolver result to a loopback or private lab server.
func TestFixture(host string, endpoint netip.AddrPort, roots *x509.CertPool) *Client {
	public := netip.MustParseAddr("8.8.8.8")
	return &Client{
		roots: roots,
		lookup: func(_ context.Context, _, name string) ([]netip.Addr, error) {
			if name != host+"." {
				return nil, ErrDestination
			}
			return []netip.Addr{public}, nil
		},
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != netip.AddrPortFrom(public, 443).String() || (!endpoint.Addr().IsLoopback() && !endpoint.Addr().IsPrivate()) {
				return nil, ErrDestination
			}
			return (&net.Dialer{}).DialContext(ctx, network, endpoint.String())
		},
	}
}
