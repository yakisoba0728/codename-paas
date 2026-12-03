package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

type lookupIP func(context.Context, string, string) ([]netip.Addr, error)
type dialContext = probe.Dial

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
	connection, err := probe.DialPublic(ctx, client.dial, network, destination.Port(), addresses)
	if errors.Is(err, probe.ErrDestination) {
		return nil, ErrDestination
	}
	return connection, err
}
