package runtime

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type (
	ID          = work.ID
	TargetRef   = work.TargetRef
	ResourceRef = work.ResourceRef
	WorkKey     = work.WorkKey
	Digest      = work.Digest
)

type ResolvedPlacement struct {
	Docker         *DockerPlacement
	Resource       ResourceRef
	Target         TargetRef
	ApplicationID  ID
	RevisionID     ID
	ImageDigest    Digest
	RestartOrdinal uint64
	Kubernetes     *KubernetesPlacement
}

func ValidResource(ref ResourceRef) bool {
	return ref.ID != (ID{}) && ref.Generation > 0 && ref.Fence > 0
}

func (p ResolvedPlacement) ValidRuntimePlacement() bool {
	if !ValidResource(p.Resource) || p.Target.TargetID == (ID{}) || p.Target.AgentID == (ID{}) {
		return false
	}
	switch p.Target.Kind {
	case work.RuntimeDocker:
		return p.Docker != nil && p.Kubernetes == nil
	case work.RuntimeKubernetes:
		return p.Kubernetes != nil && p.Docker == nil
	case work.RuntimeSwarm:
		return false
	}
	return false
}

const CapabilityRestart = work.CapabilityRestart

type CapabilitySet struct {
	Restart              bool
	Runtime              work.RuntimeKind
	Version              string
	APIVersion           string
	RoutingProfile       string
	GatewayHostname      string
	Controller           string
	Class                string
	Unsupported          bool
	Diagnostics          Diagnostics
	APIs                 []string
	KubernetesNodeLabels []map[string]string
}

type Diagnostic struct {
	Code  string
	Field string
}

type Diagnostics []Diagnostic

type RuntimePlan struct {
	Resource ResourceRef
	Target   TargetRef
	Actions  []work.TypedAction
}

// Resource identifies observed runtime state. Ready requires evidence for RevisionID.
type Observation struct {
	Applied      AppliedResource
	Docker       []DockerReplica
	Resource     ResourceRef
	Target       TargetRef
	RevisionID   ID
	Ready        bool
	Conditions   []work.ResourceCondition
	ObservedAt   time.Time
	RouteAddress *RouteAddressEvidence
	Edge         *RouteObservation
	Kubernetes   *KubernetesObservation
}

// AppliedResource identifies the latest successful resource step and the current slot revision.
type AppliedResource struct {
	Generation     work.Generation
	RevisionID     ID
	RestartOrdinal uint64
	OperationID    ID
	Step           work.StepNumber
	WorkDigest     Digest
}

type RouteProfile = string

const (
	RouteProfileGateway = ProfileGateway
	RouteProfileIngress = ProfileIngress
)

type RouteAddressEvidence struct {
	Profile            RouteProfile
	Namespace          string
	Name               string
	ResourceUID        string
	ObservedGeneration work.Generation
	PublicIPs          []netip.Addr
}

type VerifiedEnvelope struct {
	key    WorkKey
	target TargetRef
	action work.TypedAction
	digest Digest
}

// BindVerifiedEnvelope is for the verifier after checking signature, authority and freshness.
func BindVerifiedEnvelope(key WorkKey, target TargetRef, action work.TypedAction, digest Digest) (VerifiedEnvelope, error) {
	if key.InstallationID == (ID{}) || key.OrganizationID == (ID{}) || key.OperationID == (ID{}) ||
		target.AgentID == (ID{}) || key.TargetID == (ID{}) || key.TargetID != target.TargetID ||
		action == nil || digest == (Digest{}) {
		return VerifiedEnvelope{}, errors.New("incomplete verified work binding")
	}
	return VerifiedEnvelope{key: key, target: target, action: action, digest: digest}, nil
}

func (v VerifiedEnvelope) Key() WorkKey             { return v.key }
func (v VerifiedEnvelope) Target() TargetRef        { return v.target }
func (v VerifiedEnvelope) Action() work.TypedAction { return v.action }
func (v VerifiedEnvelope) Digest() Digest           { return v.digest }

var ErrRouteRestored = errors.New("last known route restored after a rejected effect")

type Outcome uint8

const (
	OutcomeObserved Outcome = iota + 1
	OutcomeRejected
	OutcomeUnknown
)

type TunnelConnectorObservation struct {
	ID      work.ID
	Current bool
}

type Receipt struct {
	TunnelConnectors []TunnelConnectorObservation
	Outcome          Outcome
	Code             string
	Resource         ResourceRef
	ObservedAt       time.Time
	PublicReadyAt    time.Time
}

type RouteIntent struct {
	Resource ResourceRef
	Hostname ApprovedHostname
	Backends []ApprovedEndpoint
}

type LastKnownRoute struct {
	Resource ResourceRef
	Digest   Digest
}

type PreparedRoute struct {
	Resource ResourceRef
	Digest   Digest
}

type RouteReceipt struct {
	Resource      ResourceRef
	AppliedAt     time.Time
	PublicReadyAt time.Time
}

type RouteObservation struct {
	Resource ResourceRef
	ReadyAt  time.Time
	Backends []BackendObservation
}

type BackendObservation struct {
	Endpoint ApprovedEndpoint
	Ready    bool
	Weak     bool
}

type ApprovedEndpoint struct {
	Host   string
	Port   uint16
	Health BackendHealth
}

type ProbeKind uint8

const (
	ProbeHTTP ProbeKind = iota + 1
	ProbeTCP
)

// BackendHealth is bound to the approved endpoint. Its zero value selects weak HTTP readiness.
type BackendHealth struct {
	Kind       ProbeKind
	Path       string
	Port       uint16
	SuccessMin uint16
	SuccessMax uint16
	Timeout    time.Duration
	Interval   time.Duration
	Weak       bool
}

func (h BackendHealth) IsWeak() bool { return h.Weak || h == (BackendHealth{}) }

type ApprovedHostname string

type ExpectedService struct {
	Resource ResourceRef
	Revision ID
	Path     string
}

type Connectivity struct {
	Reachable bool
	CheckedAt time.Time
}

type PublicProbe struct {
	Connectivity
	Revision   ID
	TLSValid   bool
	StatusCode int
}

type BuildRef ID

type BuilderCapabilities struct {
	Platforms []string
	Rootless  bool
}

type BuildIntent struct {
	Build         BuildRef
	SourceRef     string
	Commit        string
	ContextDigest Digest
}

type BuildLogSink func(context.Context, []byte) error

type PublishedArtifact struct {
	Build       BuildRef
	ImageDigest Digest
}

type BuildObservation struct {
	Build   BuildRef
	Receipt Receipt
}

type JournalCheckpoint struct {
	Instance       ID
	Counter        uint64
	Digest         Digest
	PreviousDigest Digest
}

type StoredReceipt struct {
	Key        WorkKey
	Target     TargetRef
	WorkDigest Digest
	Receipt    Receipt
}

type ObservedEffect struct {
	Resource   ResourceRef
	WorkDigest Digest
	Receipt    Receipt
}

type ReportAck struct {
	Key        WorkKey
	WorkDigest Digest
	Sequence   uint64
}
