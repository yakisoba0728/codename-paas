package placement

import (
	"slices"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

type Relocation struct {
	Slot        uint32
	Destination work.TargetRef
	// ConfirmedLostHost is the source host recorded in the reviewed operator approval.
	ConfirmedLostHost work.ID
}

type RelocationPlan struct {
	PlacementID       work.ID
	Generation        work.Generation
	Previous          Slot
	Replacement       Slot
	ConfirmedLostHost work.ID
}

// ResolveRelocation previews an operator-selected move of one stateless Docker
// replica, including a source loss explicitly recorded in the approval.
func ResolveRelocation(request Request, snapshot Snapshot, move Relocation) (RelocationPlan, error) {
	if request.Runtime != work.RuntimeDocker || move.Destination.Kind != work.RuntimeDocker {
		return RelocationPlan{}, errcode.RUN001
	}
	if request.SingleWriter || request.ServerPin != (work.ID{}) || len(request.Claims) != 0 ||
		slices.ContainsFunc(snapshot.Claims, func(claim Claim) bool { return claim.PlacementID == request.PlacementID }) {
		return RelocationPlan{}, errcode.RUN002
	}
	if request.Replicas == 0 || request.Replicas > 100 || int(request.Replicas) != len(snapshot.Assigned) ||
		move.Slot == 0 || move.Slot > request.Replicas {
		return RelocationPlan{}, errcode.RES002
	}
	members, _, err := groupMembers(snapshot.Members)
	if err != nil {
		return RelocationPlan{}, err
	}
	destination := members[move.Destination.TargetID]
	if destination.Target.Ref != move.Destination || !eligible(destination) || !fits(destination.Free, request.Demand) {
		return RelocationPlan{}, errcode.RUN002
	}
	previous, ok := relocatedSlot(snapshot.Assigned, request.Replicas, move.Slot, destination.Target.NodeID)
	if !ok {
		return RelocationPlan{}, errcode.RES002
	}
	if request.PlacementID == (work.ID{}) || snapshot.Generation == 0 || previous.Number == 0 ||
		previous.Target.TargetID == move.Destination.TargetID {
		return RelocationPlan{}, errcode.RES002
	}
	if move.ConfirmedLostHost != (work.ID{}) &&
		(move.ConfirmedLostHost != previous.HostID || members[previous.Target.TargetID].Eligible) {
		return RelocationPlan{}, errcode.RES002
	}
	return RelocationPlan{
		ConfirmedLostHost: move.ConfirmedLostHost,
		PlacementID:       request.PlacementID, Generation: snapshot.Generation, Previous: previous,
		Replacement: Slot{Allocated: request.Demand, Number: move.Slot, HostID: destination.Target.NodeID, Target: move.Destination},
	}, nil
}

// relocatedSlot validates the assigned Docker slots and returns the one being
// moved. Slot numbers and hosts must be unique, every slot must name a Docker
// target and none may already run on the destination host. The returned slot
// is zero when no assigned slot has the moved number.
func relocatedSlot(assigned []Slot, replicas, moved uint32, destinationHost work.ID) (Slot, bool) {
	seenSlots := make(map[uint32]bool, len(assigned))
	seenHosts := make(map[work.ID]bool, len(assigned))
	var previous Slot
	for _, slot := range assigned {
		if slot.Number == 0 || slot.Number > replicas || seenSlots[slot.Number] || seenHosts[slot.HostID] ||
			slot.HostID == (work.ID{}) || slot.Target.Kind != work.RuntimeDocker || slot.Target.TargetID == (work.ID{}) ||
			slot.Target.AgentID == (work.ID{}) || slot.HostID == destinationHost {
			return Slot{}, false
		}
		seenSlots[slot.Number], seenHosts[slot.HostID] = true, true
		if slot.Number == moved {
			previous = slot
		}
	}
	return previous, true
}
