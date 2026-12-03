package egress

import (
	"context"
	"net"
	"net/netip"
)

// DialLoopback binds both ends to literal loopback addresses.
func DialLoopback(ctx context.Context, source netip.Addr, endpoint netip.AddrPort) (net.Conn, error) {
	if !source.IsLoopback() || !endpoint.Addr().IsLoopback() {
		return nil, &net.AddrError{Err: "loopback endpoints required", Addr: endpoint.String()}
	}
	local := net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
	return (&net.Dialer{LocalAddr: local}).DialContext(ctx, "tcp", endpoint.String())
}
