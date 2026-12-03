package bootstrap

import (
	"net/netip"

	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/transport/egress"
)

// RouteTXT binds the zone authority and independent recursive resolver from
// trusted installation configuration before the verification handler runs.
func RouteTXT(authority, recursive netip.Addr) (routing.TXTObserver, error) {
	if authority == recursive {
		return nil, errcode.REQ006
	}
	direct, err := egress.DNSResolver(authority)
	if err != nil {
		return nil, err
	}
	public, err := egress.DNSResolver(recursive)
	if err != nil {
		return nil, err
	}
	return routing.ObserveTXT(direct, public), nil
}
