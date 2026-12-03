package rollout

import (
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// ConfirmDockerServing joins a verified edge observation with the selected
// Docker target and the applied workload revision from its journal.
func ConfirmDockerServing(expected runtime.ResolvedPlacement, approvedRoute runtime.ResourceRef, appliedAt time.Time, node runtime.Observation, route runtime.RouteObservation) bool {
	if expected.Docker == nil || expected.Target.Kind != work.RuntimeDocker ||
		!runtime.ValidResource(approvedRoute) || appliedAt.IsZero() ||
		node.Target != expected.Target || node.Resource.ID != expected.Resource.ID ||
		node.Applied.Generation != expected.Resource.Generation || node.Applied.RevisionID != expected.RevisionID ||
		node.Applied.RestartOrdinal != expected.RestartOrdinal || route.Resource != approvedRoute ||
		route.ReadyAt.Before(appliedAt) {
		return false
	}
	for _, replica := range node.Docker {
		if replica.Running && replica.RevisionID == expected.RevisionID && replica.RestartOrdinal == expected.RestartOrdinal &&
			replica.ImageDigest == expected.ImageDigest && replica.Uplink.IsValid() &&
			slices.ContainsFunc(route.Backends, func(backend runtime.BackendObservation) bool {
				address, err := netip.ParseAddr(backend.Endpoint.Host)
				return err == nil && backend.Ready && netip.AddrPortFrom(address, backend.Endpoint.Port) == replica.Uplink
			}) {
			return true
		}
	}
	return false
}
