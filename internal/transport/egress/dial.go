package egress

import (
	"context"
	"net"
	"net/netip"

	"github.com/codename-dev/codename/internal/ports"
)

type lookupIP func(context.Context, string, string) ([]netip.Addr, error)
type dialContext func(context.Context, string, string) (net.Conn, error)

func (client *Client) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal}, nil
	}
	return client.lookup(ctx, "ip", host+".")
}

func (client *Client) dialApproved(ctx context.Context, destination ApprovedDestination, network, address string) (net.Conn, error) {
	if address != destination.Address() {
		return nil, ErrDestination
	}
	addresses, err := client.resolve(ctx, destination.Host())
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 || len(addresses) > 32 {
		return nil, ErrDestination
	}
	for _, ip := range addresses {
		if !ports.PublicEgressIP(ip) {
			return nil, ErrDestination
		}
	}
	// Pass only validated literals to the dialer so DNS cannot change the socket destination.
	for _, ip := range addresses {
		connection, dialErr := client.dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), destination.Port()))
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
