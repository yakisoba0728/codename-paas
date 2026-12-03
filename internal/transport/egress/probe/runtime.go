package probe

import (
	"context"
	"net/netip"
	"strconv"
	"time"
)

// RunRuntime checks a workload from inside its relay's network namespace.
func RunRuntime(ctx context.Context, args []string) error {
	if len(args) != 4 {
		return ErrDestination
	}
	endpoint, err := netip.ParseAddrPort(args[0])
	if err != nil {
		return ErrDestination
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if args[1] == "" {
		return PrivateTCP(ctx, endpoint)
	}
	minimum, minErr := strconv.Atoi(args[2])
	maximum, maxErr := strconv.Atoi(args[3])
	if minErr != nil || maxErr != nil || minimum < 200 || maximum > 599 || minimum > maximum {
		return ErrDestination
	}
	status, err := PrivateHTTP(ctx, endpoint, args[1])
	if err == nil && (status < minimum || status > maximum) {
		return ErrDestination
	}
	return err
}
