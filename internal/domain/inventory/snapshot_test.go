package inventory

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestSnapshotListsNodesAndRuntimeTargets(t *testing.T) {
	nodes, docker := records()
	nodes = append(nodes, Node{ID: work.ID{4}, Roles: []work.AgentRole{work.RoleClusterConnector}})
	kubernetes := Target{
		Ref:    work.TargetRef{TargetID: work.ID{5}, AgentID: work.ID{6}, Kind: work.RuntimeKubernetes},
		NodeID: nodes[1].ID,
		Capabilities: runtime.CapabilitySet{
			Runtime: work.RuntimeKubernetes, Version: "v1.37.2", RoutingProfile: "gateway",
			Controller: "example.test/gateway", Class: "public",
		},
	}
	snapshot, err := NewSnapshot(nodes, []Target{docker, kubernetes})
	if err != nil {
		t.Fatal(err)
	}
	if list := snapshot.Nodes(); len(list) != 2 || list[0].ID != nodes[0].ID || !list[0].LastSeenAt.Equal(nodes[0].LastSeenAt) ||
		list[1].ID != nodes[1].ID || !list[1].LastSeenAt.IsZero() {
		t.Fatalf("nodes = %+v", list)
	}
	if list := snapshot.Targets(); len(list) != 2 || list[0].Ref != docker.Ref || list[1].Ref != kubernetes.Ref {
		t.Fatalf("targets = %+v", list)
	}
	target, ok := snapshot.Target(kubernetes.Ref.TargetID)
	if !ok || target.Ref != kubernetes.Ref || target.NodeID != kubernetes.NodeID ||
		target.Capabilities.RoutingProfile != "gateway" || !target.SupportsDeployment() {
		t.Fatalf("Kubernetes target = %+v, %t", target, ok)
	}
	if _, ok := snapshot.Target(work.ID{255}); ok {
		t.Fatal("lookup found an unenrolled target")
	}
}

func TestSnapshotOwnsMutableData(t *testing.T) {
	nodes, target := records()
	target.Capabilities.Diagnostics = runtime.Diagnostics{{Code: string(errcode.RUN002), Field: "isolation"}}
	target.Capabilities.APIs = []string{"v1"}
	snapshot, err := NewSnapshot(nodes, []Target{target})
	if err != nil {
		t.Fatal(err)
	}

	nodes[0].Roles[0] = work.RoleEdge
	target.Capabilities.Diagnostics[0].Field = "modified input"
	target.Capabilities.APIs[0] = "modified input"
	snapshot.Nodes()[0].Roles[0] = work.RoleBuilder
	listed := snapshot.Targets()[0]
	listed.Capabilities.Diagnostics[0].Field = "modified list"
	listed.Capabilities.APIs[0] = "modified list"
	entry, _ := snapshot.Target(target.Ref.TargetID)
	entry.Capabilities.Diagnostics[0].Field = "modified lookup"
	entry.Capabilities.APIs[0] = "modified lookup"

	if roles := snapshot.Nodes()[0].Roles; roles[0] != work.RoleWorkload {
		t.Fatalf("snapshot roles changed: %v", roles)
	}
	stored, _ := snapshot.Target(target.Ref.TargetID)
	if stored.Capabilities.Diagnostics[0].Field != "isolation" || stored.Capabilities.APIs[0] != "v1" || stored.SupportsDeployment() {
		t.Fatalf("snapshot capabilities changed: %+v", stored.Capabilities)
	}
}

func TestTargetDeploymentCapability(t *testing.T) {
	for _, example := range []struct {
		name string
		kind work.RuntimeKind
		caps runtime.CapabilitySet
		want bool
	}{
		{"docker", work.RuntimeDocker, runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29.10.1"}, true},
		{"unobserved", work.RuntimeDocker, runtime.CapabilitySet{}, false},
		{"unversioned", work.RuntimeDocker, runtime.CapabilitySet{Runtime: work.RuntimeDocker}, false},
		{"mismatch", work.RuntimeDocker, runtime.CapabilitySet{Runtime: work.RuntimeKubernetes, Version: "v1.37.2"}, false},
		{"disabled", work.RuntimeDocker, runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29.10.1", Unsupported: true}, false},
		{"swarm", work.RuntimeSwarm, runtime.CapabilitySet{
			Runtime: work.RuntimeSwarm, Unsupported: true,
			Diagnostics: runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "runtime"}},
		}, false},
		{"swarm-with-positive-report", work.RuntimeSwarm, runtime.CapabilitySet{Runtime: work.RuntimeSwarm, Version: "29.10.1"}, false},
		{"unknown", 0, runtime.CapabilitySet{Version: "1"}, false},
	} {
		t.Run(example.name, func(t *testing.T) {
			_, target := records()
			target.Ref.Kind, target.Capabilities = example.kind, example.caps
			if got := target.SupportsDeployment(); got != example.want {
				t.Fatalf("deployment supported = %t; want %t", got, example.want)
			}
		})
	}
}

func TestSnapshotRejectsInvalidBindings(t *testing.T) {
	nodes, target := records()
	for _, example := range []struct {
		name    string
		nodes   []Node
		targets []Target
	}{
		{"duplicate-node", append(append([]Node{}, nodes...), nodes[0]), nil},
		{"missing-node-id", []Node{{Roles: nodes[0].Roles}}, nil},
		{"missing-role", []Node{{ID: nodes[0].ID}}, nil},
		{"invalid-role", []Node{{ID: nodes[0].ID, Roles: []work.AgentRole{255}}}, nil},
		{"duplicate-role", []Node{{ID: nodes[0].ID, Roles: []work.AgentRole{work.RoleWorkload, work.RoleWorkload}}}, nil},
		{"duplicate-target", nodes, []Target{target, target}},
		{"missing-node", nil, []Target{target}},
		{"missing-agent", nodes, []Target{{
			NodeID: target.NodeID, Ref: work.TargetRef{TargetID: target.Ref.TargetID, Kind: target.Ref.Kind},
		}}},
		{"unknown-runtime", nodes, []Target{{
			NodeID: target.NodeID, Ref: work.TargetRef{TargetID: target.Ref.TargetID, AgentID: target.Ref.AgentID},
		}}},
		{"mismatched-capability", nodes, []Target{{
			NodeID: target.NodeID, Ref: target.Ref, Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeKubernetes},
		}}},
	} {
		t.Run(example.name, func(t *testing.T) {
			snapshot, err := NewSnapshot(example.nodes, example.targets)
			if !errors.Is(err, errcode.REQ006) || len(snapshot.Nodes()) != 0 || len(snapshot.Targets()) != 0 {
				t.Fatalf("invalid inventory = %v, %v; want empty snapshot and %v", snapshot, err, errcode.REQ006)
			}
		})
	}
}

func TestSnapshotAllowsUnobservedCapabilities(t *testing.T) {
	nodes, target := records()
	target.Capabilities = runtime.CapabilitySet{}
	snapshot, err := NewSnapshot(nodes, []Target{target})
	if err != nil {
		t.Fatal(err)
	}
	stored, ok := snapshot.Target(target.Ref.TargetID)
	if !ok || stored.SupportsDeployment() {
		t.Fatalf("unobserved target = %+v, %t", stored, ok)
	}
}

func records() ([]Node, Target) {
	node := Node{
		ID: work.ID{1}, Roles: []work.AgentRole{work.RoleWorkload, work.RoleEdge},
		OS: "linux", Architecture: "arm64", AgentVersion: "0.1.0", LastSeenAt: time.Unix(1, 0),
	}
	return []Node{node}, Target{
		Ref:          work.TargetRef{TargetID: work.ID{2}, AgentID: work.ID{3}, Kind: work.RuntimeDocker},
		NodeID:       node.ID,
		Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29.10.1"},
	}
}

func TestPublicDeploymentChecksRoleAndProfile(t *testing.T) {
	nodes, target := records()
	nodes[0].Roles = []work.AgentRole{work.RoleEdge}
	s, err := NewSnapshot(nodes, []Target{target})
	if err != nil {
		t.Fatal(err)
	}
	result, _ := s.Target(target.Ref.TargetID)
	if result.SupportsDeployment() {
		t.Fatal("에지 역할에서 Docker 워크로드를 허용")
	}
	nodes[0].Roles = []work.AgentRole{work.RoleClusterConnector}
	target.Ref.Kind, target.Capabilities.Runtime = work.RuntimeKubernetes, work.RuntimeKubernetes
	target.Capabilities.RoutingProfile = runtime.ProfileIngress
	s, err = NewSnapshot(nodes, []Target{target})
	if err != nil {
		t.Fatal(err)
	}
	result, _ = s.Target(target.Ref.TargetID)
	if result.SupportsDeployment() {
		t.Fatal("비공개 Ingress 프로필에서 공개 배포를 허용")
	}
}
