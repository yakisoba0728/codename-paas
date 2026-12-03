// Package placement resolves Docker slots from an authorized placement group.
package placement

import (
	"slices"

	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

type Capacity struct {
	CPUMillis   uint64
	MemoryBytes uint64
}

type Candidate struct {
	Target inventory.Target
	// Eligible includes liveness, workload role, policy and data-path prerequisites.
	Eligible bool
	Free     Capacity
	// Unverified capacity is informational when the environment does not measure it.
	CapacityUnverified bool
}

type Slot struct {
	Allocated Capacity
	Number    uint32
	HostID    work.ID
	Target    work.TargetRef
}

type Claim struct {
	PlacementID work.ID
	ID          work.ID
	HostID      work.ID
	TargetID    work.ID
}

type Request struct {
	PlacementID  work.ID
	Runtime      work.RuntimeKind
	Replicas     uint32
	ServerPin    work.ID
	SingleWriter bool
	Claims       []work.ID
	Demand       Capacity
}

type Snapshot struct {
	Generation work.Generation
	Members    []Candidate
	Assigned   []Slot
	Claims     []Claim
}

type Reservation struct {
	Slot     Slot
	Capacity Capacity
	// Temporary capacity is released only after the displaced copy is retired.
	Temporary bool
}

type Plan struct {
	PlacementID  work.ID
	ServerPin    work.ID
	Exclusive    bool
	Generation   work.Generation
	Slots        []Slot
	Claims       []Claim
	Reservations []Reservation
}

func (p Plan) Equal(other Plan) bool {
	return p.PlacementID == other.PlacementID && p.Generation == other.Generation &&
		p.ServerPin == other.ServerPin && p.Exclusive == other.Exclusive && slices.Equal(p.Slots, other.Slots) &&
		slices.Equal(p.Claims, other.Claims) && slices.Equal(p.Reservations, other.Reservations)
}

// Resolve keeps existing assignments even if the host is offline. A disconnected
// slot must be reconciled or explicitly retired before it can be replaced.
func Resolve(request Request, snapshot Snapshot) (Plan, error) {
	exclusive := request.SingleWriter || len(request.Claims) > 0
	if request.Runtime != work.RuntimeDocker {
		return Plan{}, errcode.RUN001
	}
	if request.PlacementID == (work.ID{}) || snapshot.Generation == 0 ||
		request.Replicas == 0 || request.Replicas > 100 || len(request.Claims) > 16 ||
		(exclusive && request.ServerPin == (work.ID{})) ||
		(request.ServerPin != (work.ID{}) && request.Replicas != 1) {
		return Plan{}, errcode.RUN002
	}
	members, ordered, err := groupMembers(snapshot.Members)
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{
		PlacementID: request.PlacementID, ServerPin: request.ServerPin, Exclusive: exclusive,
		Generation: snapshot.Generation, Slots: make([]Slot, request.Replicas),
	}
	occupied := make(map[work.ID]bool, request.Replicas)
	for _, slot := range snapshot.Assigned {
		if err := plan.keep(request, slot, members, occupied, exclusive); err != nil {
			return Plan{}, err
		}
	}
	if err := plan.fill(request, ordered, occupied); err != nil {
		return Plan{}, err
	}
	if err := plan.pin(request, snapshot.Claims); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

func groupMembers(input []Candidate) (map[work.ID]Candidate, []Candidate, error) {
	members := make(map[work.ID]Candidate, len(input))
	for _, member := range input {
		ref := member.Target.Ref
		if ref.TargetID == (work.ID{}) || ref.AgentID == (work.ID{}) ||
			member.Target.NodeID == (work.ID{}) || ref.Kind != work.RuntimeDocker {
			return nil, nil, errcode.RUN002
		}
		if _, exists := members[ref.TargetID]; exists {
			return nil, nil, errcode.RES002
		}
		members[ref.TargetID] = member
	}
	ordered := slices.Clone(input)
	slices.SortFunc(ordered, func(a, b Candidate) int {
		if order := slices.Compare(a.Target.NodeID[:], b.Target.NodeID[:]); order != 0 {
			return order
		}
		return slices.Compare(a.Target.Ref.TargetID[:], b.Target.Ref.TargetID[:])
	})
	return members, ordered, nil
}

func (p *Plan) keep(request Request, slot Slot, members map[work.ID]Candidate, occupied map[work.ID]bool, exclusive bool) error {
	member := members[slot.Target.TargetID]
	if slot.Number == 0 || slot.Number > request.Replicas || occupied[slot.HostID] ||
		p.Slots[slot.Number-1] != (Slot{}) || slot.Target != member.Target.Ref ||
		slot.HostID != member.Target.NodeID || !matchesPin(request, slot.HostID) {
		return errcode.RES002
	}
	demand := request.Demand
	if exclusive {
		demand = additionalCapacity(slot.Allocated, demand)
		slot.Allocated.CPUMillis += demand.CPUMillis
		slot.Allocated.MemoryBytes += demand.MemoryBytes
	}
	if !eligible(member) || !member.canReserve(demand) {
		return errcode.RUN002
	}
	occupied[slot.HostID] = true
	p.Slots[slot.Number-1] = slot
	if !exclusive || demand != (Capacity{}) {
		p.Reservations = append(p.Reservations, Reservation{Slot: slot, Capacity: demand, Temporary: !exclusive})
	}
	return nil
}

func (p *Plan) fill(request Request, ordered []Candidate, occupied map[work.ID]bool) error {
	for index, slot := range p.Slots {
		if slot != (Slot{}) {
			continue
		}
		for _, member := range ordered {
			host := member.Target.NodeID
			if occupied[host] || !matchesPin(request, host) || !eligible(member) || !member.canReserve(request.Demand) {
				continue
			}
			slot = Slot{Allocated: request.Demand, Number: uint32(index + 1), HostID: host, Target: member.Target.Ref}
			p.Slots[index] = slot
			p.Reservations = append(p.Reservations, Reservation{Slot: slot, Capacity: request.Demand})
			occupied[host] = true
			break
		}
		if slot == (Slot{}) {
			return errcode.RUN002
		}
	}
	slices.SortFunc(p.Reservations, func(a, b Reservation) int { return int(a.Slot.Number) - int(b.Slot.Number) })
	return nil
}

func matchesPin(request Request, host work.ID) bool {
	return request.ServerPin == (work.ID{}) || request.ServerPin == host
}

func eligible(member Candidate) bool {
	return member.Eligible && member.Target.SupportsDeployment()
}

func (member Candidate) canReserve(demand Capacity) bool {
	return member.CapacityUnverified || fits(member.Free, demand)
}

func fits(free, demand Capacity) bool {
	return free.CPUMillis >= demand.CPUMillis && free.MemoryBytes >= demand.MemoryBytes
}

func additionalCapacity(allocated, requested Capacity) Capacity {
	return Capacity{
		CPUMillis:   requested.CPUMillis - min(requested.CPUMillis, allocated.CPUMillis),
		MemoryBytes: requested.MemoryBytes - min(requested.MemoryBytes, allocated.MemoryBytes),
	}
}

func (p *Plan) pin(request Request, existing []Claim) error {
	current := make(map[work.ID]Claim, len(existing))
	for _, claim := range existing {
		if _, exists := current[claim.ID]; exists || claim.ID == (work.ID{}) {
			return errcode.RES002
		}
		current[claim.ID] = claim
	}
	ordered := slices.Clone(request.Claims)
	slices.SortFunc(ordered, func(a, b work.ID) int { return slices.Compare(a[:], b[:]) })
	slot := p.Slots[0]
	for i, id := range ordered {
		if id == (work.ID{}) || (i > 0 && id == ordered[i-1]) {
			return errcode.RUN002
		}
		claim := Claim{PlacementID: request.PlacementID, ID: id, HostID: slot.HostID, TargetID: slot.Target.TargetID}
		if previous, exists := current[id]; exists && previous != claim {
			return errcode.RES002
		}
		p.Claims = append(p.Claims, claim)
	}
	return nil
}
