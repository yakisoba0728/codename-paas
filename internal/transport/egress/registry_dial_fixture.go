//go:build integration || registry_pull_fixture

package egress

import (
	"context"
	"net"
	"net/netip"
)

func setRegistryFixture(client *Client, host, port string, endpoint netip.AddrPort) {
	public := netip.MustParseAddr("8.8.8.8")
	client.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
		if name != host+"." {
			return nil, ErrDestination
		}
		return []netip.Addr{public}, nil
	}
	client.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != netip.AddrPortFrom(public, endpoint.Port()).String() || !endpoint.Addr().IsLoopback() ||
			net.JoinHostPort(public.String(), port) != address {
			return nil, ErrDestination
		}
		return (&net.Dialer{}).DialContext(ctx, network, endpoint.String())
	}
}
