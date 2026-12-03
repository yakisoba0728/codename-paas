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
	seenSlots := make(map[uint32]bool, len(snapshot.Assigned))
	seenHosts := make(map[work.ID]bool, len(snapshot.Assigned))
	var previous Slot
	for _, slot := range snapshot.Assigned {
		if slot.Number == 0 || slot.Number > request.Replicas || seenSlots[slot.Number] || seenHosts[slot.HostID] ||
			slot.HostID == (work.ID{}) || slot.Target.Kind != work.RuntimeDocker || slot.Target.TargetID == (work.ID{}) ||
			slot.Target.AgentID == (work.ID{}) || slot.HostID == destination.Target.NodeID {
			return RelocationPlan{}, errcode.RES002
		}
		seenSlots[slot.Number], seenHosts[slot.HostID] = true, true
		if slot.Number == move.Slot {
			previous = slot
		}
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
