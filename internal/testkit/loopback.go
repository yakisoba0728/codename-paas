package testkit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

var errNotLoopback = errors.New("testkit: connection outside loopback")

// LoopbackDialer returns a DialContext for an HTTP transport whose TCP connections leave from the loopback address
// source, so a server under test sees each request come from that peer. It refuses any source or destination outside
// loopback.
func LoopbackDialer(source netip.Addr) func(ctx context.Context, network, address string) (net.Conn, error) {
	local := net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		target, err := netip.ParseAddrPort(address)
		if network != "tcp" || err != nil || !source.IsLoopback() || !target.Addr().IsLoopback() {
			return nil, fmt.Errorf("%w: %s from %s to %s", errNotLoopback, network, source, address)
		}
		return (&net.Dialer{LocalAddr: local}).DialContext(ctx, network, address)
	}
}
