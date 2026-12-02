// Package work defines the surface-independent identifiers used for signed work.
package work

import (
	"encoding/hex"
	"errors"
	"strings"
)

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
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return ID{}, errors.New("invalid UUID")
	}
	var encoded [32]byte
	i := 0
	for offset := range len(value) {
		if offset == 8 || offset == 13 || offset == 18 || offset == 23 {
			continue
		}
		c := value[offset]
		if !strings.ContainsRune("0123456789abcdef", rune(c)) {
			return ID{}, errors.New("invalid UUID")
		}
		encoded[i] = c
		i++
	}
	_, err := hex.Decode(id[:], encoded[:])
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
