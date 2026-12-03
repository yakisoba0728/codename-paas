//go:build integration

package egress

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// DialFixtureLoopback opens the loopback connection used by integration probes.
func DialFixtureLoopback(ctx context.Context, endpoint netip.AddrPort) (net.Conn, error) {
	if !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		return nil, &net.AddrError{Err: "expected a loopback fixture endpoint", Addr: endpoint.String()}
	}
	return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", endpoint.String())
}
