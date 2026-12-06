package bootstrap

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func routedBackend(server byte, address string) runtime.RouteWorkBackend {
	return runtime.RouteWorkBackend{Server: restartEvidenceID(server), Address: netip.MustParseAddrPort(address)}
}

func bindBackend(backend runtime.RouteWorkBackend, placement, target byte) runtime.RouteWorkBackend {
	backend.Revision, backend.Placement, backend.Target = restartEvidenceID(0x70), restartEvidenceID(placement), restartEvidenceID(target)
	return backend
}

func priorRoute(t *testing.T, backends ...runtime.RouteWorkBackend) postgres.CarriedRoute {
	t.Helper()
	shift := postgres.DockerRouteShift{ID: restartEvidenceID(0x50), Group: restartEvidenceID(0x51), Host: "app.example.test", Profile: "edge"}
	raw, _, err := dockerRouteInput(shift, backends, work.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	carried := postgres.CarriedRoute{Found: true}
	carried.Prior.Receipt.Input = raw
	return carried
}

// A slot's shift keeps the backends of the placement's other active slots and
// replaces only its own host's backend.
func TestRouteShiftBackendsCarryOtherActiveSlots(t *testing.T) {
	placement := restartEvidenceID(0x60)
	current := routedBackend(0x11, "10.0.0.11:32001")
	carried := priorRoute(t, routedBackend(0x11, "10.0.0.11:31000"), routedBackend(0x12, "10.0.0.12:31000"),
		routedBackend(0x13, "10.0.0.13:31000"))
	carried.Slots = []postgres.CarriedSlot{{Server: restartEvidenceID(0x12), Target: restartEvidenceID(0x22)}}

	got, err := routeShiftBackends(2, placement, current, carried)
	if err != nil {
		t.Fatal(err)
	}
	want := []runtime.RouteWorkBackend{current, routedBackend(0x12, "10.0.0.12:31000")}
	if !slices.Equal(got, want) {
		t.Fatalf("the shift approved %v, want the shifting slot and the other active slot %v", got, want)
	}
	// The result is the same in either input order, so the worker and the signer agree.
	reordered := priorRoute(t, routedBackend(0x13, "10.0.0.13:31000"), routedBackend(0x12, "10.0.0.12:31000"))
	reordered.Slots = carried.Slots
	again, err := routeShiftBackends(2, placement, current, reordered)
	if err != nil || !slices.Equal(again, want) {
		t.Fatalf("the backend order depends on the prior input: %v %v", again, err)
	}
}

func TestRouteShiftBackendsKeepSingleSlotContract(t *testing.T) {
	current := routedBackend(0x11, "10.0.0.11:32001")
	carried := priorRoute(t, routedBackend(0x12, "10.0.0.12:31000"))
	carried.Slots = []postgres.CarriedSlot{{Server: restartEvidenceID(0x12), Target: restartEvidenceID(0x22)}}
	for _, replicas := range []uint32{0, 1} {
		got, err := routeShiftBackends(replicas, restartEvidenceID(0x60), current, carried)
		if err != nil || !slices.Equal(got, []runtime.RouteWorkBackend{current}) {
			t.Fatalf("a single-slot shift carried another backend: %v %v", got, err)
		}
	}
	// Without a verified completion of the latest route work nothing is carried.
	carried.Found = false
	got, err := routeShiftBackends(2, restartEvidenceID(0x60), current, carried)
	if err != nil || !slices.Equal(got, []runtime.RouteWorkBackend{current}) {
		t.Fatalf("an unsettled route work carried a backend: %v %v", got, err)
	}
}

// A carried backend must match the binding form and, when bound, the same
// placement and the active slot's target. A forged or stale binding is dropped.
func TestRouteShiftBackendsRejectForeignBindings(t *testing.T) {
	placement := restartEvidenceID(0x60)
	current := bindBackend(routedBackend(0x11, "10.0.0.11:32001"), 0x60, 0x21)
	slots := []postgres.CarriedSlot{{Server: restartEvidenceID(0x12), Target: restartEvidenceID(0x22)},
		{Server: restartEvidenceID(0x13), Target: restartEvidenceID(0x23)}}
	carried := priorRoute(t,
		bindBackend(routedBackend(0x12, "10.0.0.12:31000"), 0x60, 0x22),
		// Another placement's backend on an active slot host.
		bindBackend(routedBackend(0x13, "10.0.0.13:31000"), 0x61, 0x23))
	carried.Slots = slots
	got, err := routeShiftBackends(3, placement, current, carried)
	if err != nil {
		t.Fatal(err)
	}
	want := []runtime.RouteWorkBackend{current, bindBackend(routedBackend(0x12, "10.0.0.12:31000"), 0x60, 0x22)}
	if !slices.Equal(got, want) {
		t.Fatalf("the shift approved %v, want %v", got, want)
	}

	// A backend whose bound target is not the slot's target names another node.
	forged := priorRoute(t, bindBackend(routedBackend(0x12, "10.0.0.12:31000"), 0x60, 0x23))
	forged.Slots = slots
	got, err = routeShiftBackends(3, placement, current, forged)
	if err != nil || !slices.Equal(got, []runtime.RouteWorkBackend{current}) {
		t.Fatalf("a backend bound to another node's target was carried: %v %v", got, err)
	}

	// An unbound backend is not carried into a bound route.
	unbound := priorRoute(t, routedBackend(0x12, "10.0.0.12:31000"))
	unbound.Slots = slots
	got, err = routeShiftBackends(3, placement, current, unbound)
	if err != nil || !slices.Equal(got, []runtime.RouteWorkBackend{current}) {
		t.Fatalf("a backend of another binding form was carried: %v %v", got, err)
	}
}

func TestRouteShiftBackendsRejectMalformedPriorWork(t *testing.T) {
	carried := postgres.CarriedRoute{Found: true}
	carried.Prior.Receipt.Input = []byte("not a work input")
	if _, err := routeShiftBackends(2, restartEvidenceID(0x60), routedBackend(0x11, "10.0.0.11:32001"), carried); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("a malformed prior route work was accepted: %v", err)
	}
	if _, _, err := dockerRouteInput(postgres.DockerRouteShift{ID: restartEvidenceID(0x50), Group: restartEvidenceID(0x51),
		Host: "app.example.test", Profile: "edge"}, nil, work.Digest{}); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("an empty backend set was encoded: %v", err)
	}
}
