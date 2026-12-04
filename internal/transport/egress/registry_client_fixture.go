//go:build registry_pull_fixture

package egress

import (
	"net"
	"net/netip"
	"os"
	"strings"
)

func configureRegistryFixture(client *Client) {
	origin, endpoint, found := strings.Cut(os.Getenv("CODENAME_TEST_REGISTRY_ENDPOINT"), "=")
	host, port, err := net.SplitHostPort(origin)
	target, parseErr := netip.ParseAddrPort(endpoint)
	if found && err == nil && parseErr == nil && target.Addr().IsLoopback() {
		setRegistryFixture(client, host, port, target)
	}
}
