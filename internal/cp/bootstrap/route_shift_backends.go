package bootstrap

import (
	"net/netip"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// routeShiftBackends is the backend set a slot's shift approves. A replicated
// placement keeps the backends of its other active slots from the route work
// the edge completed last. The shifting slot's backend replaces its own. A
// backend on a host without an active slot, or with a different binding form,
// is dropped rather than carried.
func routeShiftBackends(replicas uint32, placement work.ID, current runtime.RouteWorkBackend,
	carried postgres.CarriedRoute) ([]runtime.RouteWorkBackend, error) {
	backends := []runtime.RouteWorkBackend{current}
	if replicas <= 1 || !carried.Found {
		return backends, nil
	}
	previous := new(agentwire.WorkInput)
	if agentwire.Decode(carried.Prior.Receipt.Input, previous) != nil || previous.GetApplyRoute() == nil {
		return nil, errcode.RUN002
	}
	bound := current.Revision != (work.ID{})
	for _, endpoint := range previous.GetApplyRoute().GetBackends() {
		backend, ok := carriedSlotBackend(endpoint, carried.Slots, placement, current.Server, bound)
		if !ok {
			continue
		}
		if slices.ContainsFunc(backends, func(seen runtime.RouteWorkBackend) bool { return seen.Server == backend.Server }) {
			return nil, errcode.RUN002
		}
		backends = append(backends, backend)
	}
	slices.SortFunc(backends, func(a, b runtime.RouteWorkBackend) int { return slices.Compare(a.Server[:], b.Server[:]) })
	return backends, nil
}

// carriedSlotBackend keeps a prior backend only on another active slot's host,
// in the current binding form and, when bound, for this placement and the
// slot's own target.
func carriedSlotBackend(endpoint routeEndpoint, slots []postgres.CarriedSlot, placement, shifting work.ID,
	bound bool) (runtime.RouteWorkBackend, bool) {
	server, err := work.ParseID(endpoint.GetUid())
	if err != nil || server == shifting {
		return runtime.RouteWorkBackend{}, false
	}
	slot := slices.IndexFunc(slots, func(slot postgres.CarriedSlot) bool { return slot.Server == server })
	if slot < 0 || (endpoint.GetRevisionId() != "") != bound {
		return runtime.RouteWorkBackend{}, false
	}
	backend, ok := carriedBackend(endpoint.GetPrivateAddress(), endpoint.GetPort(), server)
	if !ok || !bound {
		return backend, ok
	}
	revision, revisionErr := work.ParseID(endpoint.GetRevisionId())
	placed, placedErr := work.ParseID(endpoint.GetPlacementId())
	target, targetErr := work.ParseID(endpoint.GetWorkloadTargetId())
	if revisionErr != nil || placedErr != nil || targetErr != nil || placed != placement || target != slots[slot].Target {
		return runtime.RouteWorkBackend{}, false
	}
	backend.Revision, backend.Placement, backend.Target = revision, placed, target
	return backend, true
}

// routeEndpoint is the part of a signed route backend that a shift reads.
type routeEndpoint interface {
	GetUid() string
	GetPrivateAddress() string
	GetPort() uint32
	GetRevisionId() string
	GetPlacementId() string
	GetWorkloadTargetId() string
}

func carriedBackend(address string, port uint32, server work.ID) (runtime.RouteWorkBackend, bool) {
	addr, err := netip.ParseAddr(address)
	if err != nil || !validate.PrivateBackendIP(addr) || port == 0 || port > 65535 || server == (work.ID{}) {
		return runtime.RouteWorkBackend{}, false
	}
	return runtime.RouteWorkBackend{Server: server, Address: netip.AddrPortFrom(addr, uint16(port))}, true
}
