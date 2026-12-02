package egress

import (
	"context"
	"net"
	"net/netip"
)

var publicV6 = netip.MustParsePrefix("2000::/3")

var deniedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func public(address netip.Addr) bool {
	if address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || (address.Is6() && !publicV6.Contains(address)) {
		return false
	}
	for _, prefix := range deniedNetworks {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

type lookupIP func(context.Context, string, string) ([]netip.Addr, error)
type dialContext func(context.Context, string, string) (net.Conn, error)

func (client *Client) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal}, nil
	}
	return client.lookup(ctx, "ip", host+".")
}

func (client *Client) dialApproved(ctx context.Context, destination ApprovedDestination, network, address string) (net.Conn, error) {
	if address != destination.address() {
		return nil, ErrDestination
	}
	addresses, err := client.resolve(ctx, destination.host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 || len(addresses) > 32 {
		return nil, ErrDestination
	}
	for _, ip := range addresses {
		if !public(ip) {
			return nil, ErrDestination
		}
	}
	// Pass only validated literals to the dialer so DNS cannot change the socket destination.
	for _, ip := range addresses {
		connection, dialErr := client.dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), destination.port))
		if dialErr == nil {
			return connection, nil
		}
		err = dialErr
		if ctx.Err() != nil {
			break
		}
	}
	return nil, err
}
