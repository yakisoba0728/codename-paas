package egress

import "github.com/codename-dev/codename/internal/ports/outbound"

var ErrDestination = outbound.ErrDestination

type ApprovedDestination = outbound.ApprovedDestination

func ApproveDestination(scope string) (ApprovedDestination, error) {
	return outbound.ApproveDestination(scope)
}
