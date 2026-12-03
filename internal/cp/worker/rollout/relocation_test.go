package rollout

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/domain/placement"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestLostHostRelocationPlan(t *testing.T) {
	previous := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{11}}
	next := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{2}, AgentID: work.ID{12}}
	request := placement.Request{PlacementID: work.ID{5}, Runtime: work.RuntimeDocker, Replicas: 1}
	snapshot := placement.Snapshot{
		Generation: 1,
		Assigned:   []placement.Slot{{Number: 1, HostID: work.ID{10}, Target: previous}},
		Members: []placement.Candidate{
			{Target: inventory.Target{Ref: previous, NodeID: work.ID{10}}},
			{Target: inventory.Target{Ref: next, NodeID: work.ID{20}, Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29.10.1"}}, Eligible: true},
		},
	}
	move := placement.Relocation{Slot: 1, Destination: next, ConfirmedLostHost: work.ID{10}}
	approved, err := placement.ResolveRelocation(request, snapshot, move)
	if err != nil {
		t.Fatal(err)
	}
	current := runtime.ResolvedPlacement{Resource: work.ResourceRef{ID: work.ID{3}, Generation: 1, Fence: 1},
		ApplicationID: work.ID{4}, RevisionID: work.ID{5}, ImageDigest: work.Digest{7}, Target: previous,
		Docker: &runtime.DockerPlacement{InstallationID: work.ID{6}, OrganizationID: work.ID{8}, EnvironmentID: work.ID{9},
			Operation: runtime.DockerEnsure, Repository: "registry.example/app", Port: 8080, Replicas: 1}}
	n := current.Resource
	n.Generation, n.Fence = 2, 2
	operation := DockerRelocation{Placement: request, Move: move, Approved: approved, Current: current, Resource: n}
	if _, err := operation.Execute(t.Context(), snapshot, func(_ context.Context, target runtime.TargetRef, action runtime.DockerAction) (runtime.Receipt, error) {
		if target != next || action.Kind() != work.ActionEnsureRevision {
			t.Fatalf("dispatched to the lost node: %v %v", target, action.Kind())
		}
		return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: n, ObservedAt: time.Now()}, nil
	}); err != nil {
		t.Fatal(err)
	}
}
