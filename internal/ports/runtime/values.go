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

func ValidResource(ref ResourceRef) bool { return work.ValidResource(ref) }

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

type VerifiedEnvelope = work.VerifiedEnvelope

func BindVerifiedEnvelope(key WorkKey, target TargetRef, action work.TypedAction, digest Digest) (VerifiedEnvelope, error) {
	return work.BindVerifiedEnvelope(key, target, action, digest)
}

var ErrRouteRestored = errors.New("last known route restored after a rejected effect")

type Outcome uint8

const (
	OutcomeObserved Outcome = iota + 1
	OutcomeRejected
	OutcomeUnknown
)

type TunnelConnectorObservation = work.TunnelConnectorObservation

type Receipt struct {
	VerifiedBuild    *work.VerifiedBuild
	TunnelConnectors []TunnelConnectorObservation
	Outcome          Outcome
	Code             string
	Resource         ResourceRef
	ObservedAt       time.Time
	PublicReadyAt    time.Time
}

type RouteIntent = work.RouteIntent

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
	Resource   ResourceRef
	ReadyAt    time.Time
	Backends   []BackendObservation
	Transition *RouteIntent
	// Certificate is the leaf a route probe verified for the route host. It is nil without a verified TLS probe.
	Certificate *ServingCertificate
}

// ServingCertificate is the leaf a route probe verified for its host name (D-014, 2026-12-08).
type ServingCertificate struct {
	LeafSHA256 Digest
	NotAfter   time.Time
	ServerName ApprovedHostname
}

type BackendObservation struct {
	Endpoint ApprovedEndpoint
	Ready    bool
	Weak     bool
}

type (
	ApprovedEndpoint = work.ApprovedEndpoint
	ProbeKind        = work.ProbeKind
	BackendHealth    = work.BackendHealth
	ApprovedHostname = work.ApprovedHostname
)

const (
	ProbeHTTP = work.ProbeHTTP
	ProbeTCP  = work.ProbeTCP
)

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
	// Certificate is the leaf whose chain and name the probe verified for the host.
	Certificate *ServingCertificate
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
