package ports

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type FleetQuery struct {
	Scope         TenantScope
	ID, After     work.ID
	Group, Target work.ID
	Runtime, Role string
	Limit         int32
}

type FleetObject struct {
	ID               work.ID
	Name             string
	Generation       int64
	Created, Updated *time.Time
}

func (o FleetObject) FleetID() work.ID { return o.ID }

type FleetServer struct {
	FleetObject
	Roles               []string
	Network             string
	PrivateAddress      *netip.Addr
	Labels              json.RawMessage
	IsolationDegraded   bool
	OpenTailnetAccepted bool
	LastSeen            *time.Time
	Decommissioned      *time.Time
}

type FleetCluster struct {
	FleetObject
	Distribution   string
	Capabilities   json.RawMessage
	Verified       bool
	Decommissioned *time.Time
}

type FleetTargetRef struct {
	Server, Cluster work.ID
}

type FleetTarget struct {
	FleetObject
	FleetTargetRef
	Runtime      string
	Capabilities json.RawMessage
}

type FleetAgent struct {
	Quarantine *IdentityQuarantine
	FleetObject
	Target                              FleetTargetRef
	Fingerprint                         work.Digest
	Approved, LastSeen, Revoked, Expiry *time.Time
}

type FleetAssignment struct {
	FleetObject
	Placement, Server      work.ID
	Slot                   int
	CPUMillis, MemoryBytes int64
	Observed, Retired      *time.Time
	// Serving is the edge's signed view of a routed Docker slot. It is nil
	// when no edge has reported the slot's route.
	Serving *FleetAssignmentServing
}

// FleetAssignmentServing reports whether the edge serves this slot's backend
// and how many of the placement's desired replicas it serves.
type FleetAssignmentServing struct {
	Ready                  bool
	ReadyReplicas, Desired int
	ObservedAt             time.Time
}

type FleetGroup struct {
	FleetObject
	Runtime, Region string
	Edge            work.ID
	Members         []work.ID
}

type FleetEnrollment struct {
	Quarantine *IdentityQuarantine
	FleetObject
	Target      FleetTargetRef
	Fingerprint work.Digest
	Phase       string
	Expires     time.Time
}

type FleetReader interface {
	FleetServers(context.Context, FleetQuery) ([]FleetServer, error)
	FleetClusters(context.Context, FleetQuery) ([]FleetCluster, error)
	FleetTargets(context.Context, FleetQuery) ([]FleetTarget, error)
	FleetAgents(context.Context, FleetQuery) ([]FleetAgent, error)
	FleetAssignments(context.Context, FleetQuery) ([]FleetAssignment, error)
	FleetGroups(context.Context, FleetQuery) ([]FleetGroup, error)
	FleetEnrollments(context.Context, FleetQuery) ([]FleetEnrollment, error)
}

type FleetPlanSubjects interface {
	FleetPlanSubject(context.Context, TenantScope, Action, string) (work.ID, error)
}

type PlacementExplainQuery struct {
	Scope                      TenantScope
	Application, Group, Server work.ID
	Service                    string
	Replicas                   int
	Labels                     map[string]string
	HasResourceRequest         bool
}

type FleetPlacementCandidate struct {
	Target, Server work.ID
	Eligible       bool
	Reasons        []string
}

type FleetPlacementSlot struct {
	Slot, Order  int
	Target, From work.ID
	Action       string
}

type FleetPlacementNode struct {
	Target   work.ID
	Name     string
	Eligible bool
	Reasons  []string
}

type FleetPlacementExplanation struct {
	Runtime, Decision, UnsupportedReason string
	BasisGeneration                      int64
	Candidates                           []FleetPlacementCandidate
	Slots                                []FleetPlacementSlot
	Available, EligibleNodeCount         int
	Nodes                                []FleetPlacementNode
}

type FleetPlacementReader interface {
	ExplainFleetPlacement(context.Context, PlacementExplainQuery) (FleetPlacementExplanation, error)
}
