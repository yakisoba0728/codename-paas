package ports

import (
	"net/netip"

	"github.com/codename-dev/codename/internal/ports/outbound"
)

var ErrDestination = outbound.ErrDestination

type (
	ApprovedDestination = outbound.ApprovedDestination
	BoundedRequest      = outbound.BoundedRequest
	BoundedResponse     = outbound.BoundedResponse
	Egress              = outbound.Egress
)

func ApproveDestination(scope string) (ApprovedDestination, error) {
	return outbound.ApproveDestination(scope)
}

func PublicEgressIP(address netip.Addr) bool { return outbound.PublicEgressIP(address) }
