// Package inventory describes enrolled nodes and their runtime targets.
package inventory

import (
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Node struct {
	ID           work.ID
	Roles        []work.AgentRole
	OS           string
	Architecture string
	AgentVersion string
	LastSeenAt   time.Time
}

type Target struct {
	Ref          runtime.TargetRef
	NodeID       work.ID
	Capabilities runtime.CapabilitySet
	nodeRoles    []work.AgentRole
}

// SupportsDeployment reports runtime capability. Placement still needs current liveness and authorization.
func (t Target) SupportsDeployment() bool {
	caps := t.Capabilities
	switch t.Ref.Kind {
	case work.RuntimeDocker:
		if len(t.nodeRoles) != 0 && !slices.Contains(t.nodeRoles, work.RoleWorkload) {
			return false
		}
	case work.RuntimeKubernetes:
		if caps.RoutingProfile != runtime.ProfileGateway ||
			(len(t.nodeRoles) != 0 && !slices.Contains(t.nodeRoles, work.RoleClusterConnector)) {
			return false
		}
	case work.RuntimeSwarm:
		return false
	default:
		return false
	}
	return caps.Runtime == t.Ref.Kind && caps.Version != "" && !caps.Unsupported && len(caps.Diagnostics) == 0
}

type Snapshot struct {
	nodes   []Node
	targets []Target
	byID    map[work.ID]int
}

// NewSnapshot builds a read-only inventory from one organization's enrolled records.
func NewSnapshot(nodes []Node, targets []Target) (Snapshot, error) {
	nodeIDs := make(map[work.ID][]work.AgentRole, len(nodes))
	snapshot := Snapshot{
		nodes:   make([]Node, 0, len(nodes)),
		targets: make([]Target, 0, len(targets)),
		byID:    make(map[work.ID]int, len(targets)),
	}
	for _, node := range nodes {
		if _, exists := nodeIDs[node.ID]; exists || !node.valid() {
			return Snapshot{}, errcode.REQ006
		}
		nodeIDs[node.ID] = slices.Clone(node.Roles)
		snapshot.nodes = append(snapshot.nodes, node.clone())
	}
	for _, target := range targets {
		roles, enrolled := nodeIDs[target.NodeID]
		if _, exists := snapshot.byID[target.Ref.TargetID]; exists || !enrolled || !target.valid() {
			return Snapshot{}, errcode.REQ006
		}
		snapshot.byID[target.Ref.TargetID] = len(snapshot.targets)
		target.nodeRoles = roles
		snapshot.targets = append(snapshot.targets, target.clone())
	}
	return snapshot, nil
}

func (s Snapshot) Nodes() []Node {
	nodes := slices.Clone(s.nodes)
	for i := range nodes {
		nodes[i] = nodes[i].clone()
	}
	return nodes
}

func (s Snapshot) Targets() []Target {
	targets := slices.Clone(s.targets)
	for i := range targets {
		targets[i] = targets[i].clone()
	}
	return targets
}

func (s Snapshot) Target(id work.ID) (Target, bool) {
	i, ok := s.byID[id]
	if !ok {
		return Target{}, false
	}
	return s.targets[i].clone(), true
}

func (n Node) valid() bool {
	if n.ID == (work.ID{}) || len(n.Roles) == 0 {
		return false
	}
	for i, role := range n.Roles {
		if role < work.RoleWorkload || role > work.RoleClusterConnector || slices.Contains(n.Roles[:i], role) {
			return false
		}
	}
	return true
}

func (n Node) clone() Node {
	n.Roles = slices.Clone(n.Roles)
	return n
}

func (t Target) valid() bool {
	ref := t.Ref
	return ref.TargetID != (work.ID{}) && ref.AgentID != (work.ID{}) &&
		ref.Kind >= work.RuntimeDocker && ref.Kind <= work.RuntimeSwarm &&
		(t.Capabilities.Runtime == 0 || t.Capabilities.Runtime == ref.Kind)
}

func (t Target) clone() Target {
	t.Capabilities.Diagnostics = slices.Clone(t.Capabilities.Diagnostics)
	t.Capabilities.APIs = slices.Clone(t.Capabilities.APIs)
	return t
}
