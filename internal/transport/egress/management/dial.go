// Package management contains the management HTTPS client's TCP dialer.
package management

import (
	"context"
	"net"
	"time"
)

// DialContext bounds the TCP connect for a transport that has already verified
// that the request targets the configured management origin.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, net.UnknownNetworkError(network)
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
}

// DialUnixContext connects to a local management or SSH agent socket.
func DialUnixContext(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
}
