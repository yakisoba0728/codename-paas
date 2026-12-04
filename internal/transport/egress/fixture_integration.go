//go:build integration

package egress

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"path/filepath"
	"time"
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

// DialFixtureLoopback opens the loopback connection used by integration probes.
func DialFixtureLoopback(ctx context.Context, endpoint netip.AddrPort) (net.Conn, error) {
	if !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		return nil, &net.AddrError{Err: "expected a loopback fixture endpoint", Addr: endpoint.String()}
	}
	return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", endpoint.String())
}

// DialFixtureUnix connects to a local socket prepared by an integration fixture.
func DialFixtureUnix(ctx context.Context, path string) (net.Conn, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, &net.AddrError{Err: "expected an absolute fixture socket path", Addr: path}
	}
	return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", path)
}

// TestRegistryEndpoint maps a policy-approved lookup onto the disposable TLS registry.
func TestRegistryEndpoint(host, port string, endpoint netip.AddrPort, roots *x509.CertPool) *Client {
	client := New()
	client.roots = roots
	setRegistryFixture(client, host, port, endpoint)
	return client
}
