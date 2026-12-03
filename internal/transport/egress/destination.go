package egress

import "github.com/codename-dev/codename/internal/ports"

var ErrDestination = ports.ErrDestination

type ApprovedDestination = ports.ApprovedDestination

func ApproveDestination(scope string) (ApprovedDestination, error) {
	return ports.ApproveDestination(scope)
}
