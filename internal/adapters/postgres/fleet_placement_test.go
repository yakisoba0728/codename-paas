package postgres

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestExplainDockerSlotsKeepsAssignmentsAndFillsInHostOrder(t *testing.T) {
	id := func(v byte) work.ID { return work.ID{v} }
	assigned := []sqlgen.ReadFleetPlacementSlotsRow{
		{Slot: 1, TargetID: postgresID(id(1)), ServerID: postgresID(id(9))},
		{Slot: 2, TargetID: postgresID(id(2)), ServerID: postgresID(id(3)), NeedsReplacement: true},
		{Slot: 3, TargetID: postgresID(id(3)), ServerID: postgresID(id(8))},
	}
	candidates := []ports.FleetPlacementCandidate{
		{Target: id(4), Server: id(7), Eligible: true},
		{Target: id(3), Server: id(8), Eligible: true},
		{Target: id(2), Server: id(3), Eligible: true},
		{Target: id(5), Server: id(4), Eligible: true},
		{Target: id(1), Server: id(9), Eligible: false},
	}
	got, available := explainDockerSlots(5, candidates, assigned)
	want := []ports.FleetPlacementSlot{
		{Slot: 1, Order: 1, Target: id(5), From: id(1), Action: "move"},
		{Slot: 2, Order: 2, Target: id(2), Action: "replace"},
		{Slot: 3, Order: 0, Target: id(3), Action: "keep"},
		{Slot: 4, Order: 3, Target: id(4), Action: "create"},
	}
	if available != 4 || !slices.Equal(got, want) {
		t.Fatalf("slots = %+v, available = %d", got, available)
	}
}

func TestExplainKubernetesNodesSortsAndExplainsEligibility(t *testing.T) {
	target := work.ID{1}
	result := ports.FleetPlacementExplanation{Candidates: []ports.FleetPlacementCandidate{{Target: target, Eligible: true}}}
	labels := map[string]string{"zone": "east"}
	err := explainKubernetesNodes(&result, labels, map[work.ID][]runtime.KubernetesNode{target: {
		{Name: "tainted", Ready: true, Labels: labels, Taints: []runtime.KubernetesNodeTaint{{Effect: "NoSchedule"}}},
		{Name: "ready", Ready: true, Labels: labels},
		{Name: "cordoned", Ready: true, Labels: labels, Unschedulable: true},
		{Name: "wrong-zone", Ready: true, Labels: map[string]string{"zone": "west"}},
		{Name: "not-ready", Labels: labels},
		{Name: "evicts", Ready: true, Labels: labels, Taints: []runtime.KubernetesNodeTaint{{Effect: "NoExecute"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	wantReasons := map[string][]string{
		"cordoned": {"node-unschedulable"}, "evicts": {"untolerated-taint"},
		"not-ready": {"node-not-ready"}, "tainted": {"untolerated-taint"}, "wrong-zone": {"labels-mismatch"},
	}
	names := make([]string, 0, len(result.Nodes))
	for _, node := range result.Nodes {
		names = append(names, node.Name)
		if !slices.Equal(node.Reasons, wantReasons[node.Name]) || node.Eligible != (len(node.Reasons) == 0) {
			t.Errorf("unexpected node decision %+v, want reasons %v", node, wantReasons[node.Name])
		}
	}
	want := []string{"cordoned", "evicts", "not-ready", "ready", "tainted", "wrong-zone"}
	if !slices.Equal(names, want) || result.EligibleNodeCount != 1 {
		t.Fatalf("nodes=%v eligible count=%d", names, result.EligibleNodeCount)
	}
}

func TestExplainKubernetesNodesRejectsOverLimit(t *testing.T) {
	target := work.ID{1}
	result := ports.FleetPlacementExplanation{Candidates: []ports.FleetPlacementCandidate{{Target: target, Eligible: true}}}
	nodes := make([]runtime.KubernetesNode, runtime.KubernetesInventoryMaxNodes+1)
	for i := range nodes {
		nodes[i] = runtime.KubernetesNode{Name: fmt.Sprintf("node-%03d", i), Ready: true}
	}
	err := explainKubernetesNodes(&result, nil, map[work.ID][]runtime.KubernetesNode{target: nodes})
	if !errors.Is(err, errcode.RUN002) || len(result.Nodes) != 0 {
		t.Fatalf("oversized inventory yielded %d node decisions, error=%v", len(result.Nodes), err)
	}
}
