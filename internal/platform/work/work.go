// Package work defines the surface-independent identifiers used for signed work.
package work

import (
	"encoding/hex"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
)

const RunBuildTimeout = 20 * time.Minute

const CapabilityRestart = "rollout.restart"
const DockerRevisionCapability = "docker.ensure-revision"

const TunnelConnectorImage = "docker.io/cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6"

type ID [16]byte
type Digest [32]byte
type Generation uint64
type ResourceFence uint64
type ScopeKind uint8
type AgentRole uint8
type RuntimeKind uint8
type ActionKind uint16
type StepNumber uint32
type ResourceCondition uint8

// Standalone route changes use steps 1 through 4. Rollout tunnel shifts use
// a separate step so the edge can identify when public HTTPS must be ready.
const FirstRolloutRouteStep = 5

const (
	ScopeInstallation ScopeKind = iota + 1
	ScopeOrganization
	ScopeProject
	ScopeEnvironment
)

const (
	RoleWorkload AgentRole = iota + 1
	RoleEdge
	RoleBuilder
	RoleClusterConnector
)

const (
	RuntimeDocker RuntimeKind = iota + 1
	RuntimeKubernetes
	RuntimeSwarm
)

const (
	ActionEnsureRevision ActionKind = iota + 1
	ActionSetReplicas
	ActionRetireRevision
	ActionEnsureVolume
	ActionApplyRoute
	ActionRunBuild
	ActionDeliverSecret
	ActionApplyAgentUpgrade
	ActionEnsureTunnelConnector
	ActionRetireTunnelConnector
)

const (
	ResourceReady ResourceCondition = iota + 1
	ResourceServing
	ResourceMissing
	ResourceIsolationDegraded
)

type WorkKey struct {
	InstallationID ID
	OrganizationID ID
	OperationID    ID
	Step           StepNumber
	TargetID       ID
}

type TargetRef struct {
	Kind     RuntimeKind
	TargetID ID
	AgentID  ID
}

type ResourceRef struct {
	ID         ID
	Generation Generation
	Fence      ResourceFence
}

type TypedAction interface {
	Kind() ActionKind
	Resource() ResourceRef
}

func ParseID(value string) (ID, error) {
	var id ID
	if validate.UUID(value) != nil {
		return ID{}, errors.New("invalid UUID")
	}
	var digits [32]byte
	copy(digits[0:8], value[0:8])
	copy(digits[8:12], value[9:13])
	copy(digits[12:16], value[14:18])
	copy(digits[16:20], value[19:23])
	copy(digits[20:32], value[24:36])
	_, err := hex.Decode(id[:], digits[:])
	return id, err
}

func (id ID) String() string {
	var encoded [36]byte
	hex.Encode(encoded[0:8], id[0:4])
	hex.Encode(encoded[9:13], id[4:6])
	hex.Encode(encoded[14:18], id[6:8])
	hex.Encode(encoded[19:23], id[8:10])
	hex.Encode(encoded[24:36], id[10:16])
	encoded[8], encoded[13], encoded[18], encoded[23] = '-', '-', '-', '-'
	return string(encoded[:])
}

func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *ID) UnmarshalText(data []byte) error {
	value, err := ParseID(string(data))
	if err == nil {
		*id = value
	}
	return err
}

func (digest Digest) String() string { return hex.EncodeToString(digest[:]) }

type VerifiedBuild struct {
	Source                  ID
	Repository, Ref, Commit string
	Image                   Digest
	VerifiedAt              time.Time
}
