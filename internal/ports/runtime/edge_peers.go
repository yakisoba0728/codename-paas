package runtime

import (
	"net/netip"
	"slices"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// EdgePeerRange permits allocator-selected uplink ports on a configured host.
type EdgePeerRange struct {
	Address netip.Addr `json:"address"`
	First   uint16     `json:"first"`
	Last    uint16     `json:"last"`
}

func (peer EdgePeerRange) Valid() bool {
	return validate.PrivateBackendIP(peer.Address) && peer.First != 0 && peer.First <= peer.Last
}

func EdgePeerAllowed(exact []netip.AddrPort, ranges []EdgePeerRange, endpoint netip.AddrPort) bool {
	if endpoint.Port() == 0 || !validate.PrivateBackendIP(endpoint.Addr()) {
		return false
	}
	return slices.Contains(exact, endpoint) || slices.ContainsFunc(ranges, func(peer EdgePeerRange) bool {
		return peer.Valid() && endpoint.Addr() == peer.Address && endpoint.Port() >= peer.First && endpoint.Port() <= peer.Last
	})
}
