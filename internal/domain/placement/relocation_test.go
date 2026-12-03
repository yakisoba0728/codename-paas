package placement

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestResolveRelocationHonorsApprovedDestinationAndVolumePin(t *testing.T) {
	first, failed, spare := candidate(1, 11), candidate(2, 21), candidate(3, 31)
	failed.Eligible = false
	request := Request{PlacementID: work.ID{8}, Runtime: work.RuntimeDocker, Replicas: 2, Demand: Capacity{100, 200}}
	snapshot := Snapshot{Generation: 4, Members: []Candidate{first, failed, spare}, Assigned: []Slot{
		{Number: 1, HostID: first.Target.NodeID, Target: first.Target.Ref},
		{Number: 2, HostID: failed.Target.NodeID, Target: failed.Target.Ref},
	}}
	if _, err := Resolve(request, snapshot); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("ordinary resolver replaced an unavailable assignment: %v", err)
	}
	move := Relocation{Slot: 2, Destination: spare.Target.Ref}
	plan, err := ResolveRelocation(request, snapshot, move)
	if err != nil || plan.Previous != snapshot.Assigned[1] || plan.Replacement.Target != spare.Target.Ref ||
		plan.Replacement.Number != 2 || plan.Replacement.Allocated != request.Demand || plan.Generation != snapshot.Generation {
		t.Fatalf("incorrect operator relocation: %+v %v", plan, err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Request, *Snapshot, *Relocation)
		want   error
	}{
		{"volume pin", func(_ *Request, s *Snapshot, _ *Relocation) { s.Claims = []Claim{{PlacementID: request.PlacementID}} }, errcode.RUN002},
		{"writer", func(r *Request, _ *Snapshot, _ *Relocation) { r.SingleWriter = true }, errcode.RUN002},
		{"another occupied slot", func(_ *Request, _ *Snapshot, m *Relocation) { m.Destination = first.Target.Ref }, errcode.RES002},
		{"another agent", func(_ *Request, _ *Snapshot, m *Relocation) { m.Destination.AgentID[1] ^= 1 }, errcode.RUN002},
		{"unspecified slot", func(_ *Request, _ *Snapshot, m *Relocation) { m.Slot = 0 }, errcode.RES002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, s, m := request, snapshot, move
			tc.mutate(&r, &s, &m)
			if _, err := ResolveRelocation(r, s, m); !errors.Is(err, tc.want) {
				t.Fatalf("operator relocation returned %v, want %v", err, tc.want)
			}
		})
	}
}
