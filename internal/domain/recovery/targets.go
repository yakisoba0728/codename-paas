package recovery

import "github.com/codename-dev/codename/internal/platform/work"

type TargetKind string

const (
	NodeTarget     TargetKind = "node"
	ProviderTarget TargetKind = "provider"
)

type TargetRef struct {
	Kind         TargetKind
	Organization work.ID
	ID           work.ID
}

func ParseTargetRef(raw string) (TargetRef, error) {
	subject, err := ParseSubjectRef(raw)
	if err != nil {
		return TargetRef{}, ErrRestore
	}
	switch subject.Kind {
	case SubjectNode:
		return TargetRef{Kind: NodeTarget, Organization: subject.Organization, ID: subject.Agent}, nil
	case SubjectProvider:
		return TargetRef{Kind: ProviderTarget, Organization: subject.Organization, ID: subject.ID}, nil
	case SubjectInstallation, SubjectDestination, SubjectCheckpointKey, SubjectAccount, SubjectSession, SubjectMembership, SubjectProjectGrant, SubjectToken, SubjectCertificate:
		return TargetRef{}, ErrRestore
	default:
		return TargetRef{}, ErrRestore
	}
}

func (ref TargetRef) Reference() SubjectRef {
	return SubjectRef("org/" + ref.Organization.String() + "/" + string(ref.Kind) + "/" + ref.ID.String())
}

func (ref TargetRef) Valid() bool {
	return ref.Organization != (work.ID{}) && ref.ID != (work.ID{}) && (ref.Kind == NodeTarget || ref.Kind == ProviderTarget)
}

func (kind TargetKind) Stage() Stage {
	switch kind {
	case NodeTarget:
		return AwaitingNodes
	case ProviderTarget:
		return AwaitingProviders
	default:
		return ""
	}
}

type TargetState string

const (
	TargetPending  TargetState = "pending"
	TargetComplete TargetState = "complete"
	TargetExcluded TargetState = "excluded"
)

type TargetStatus struct {
	Ref    SubjectRef  `json:"ref"`
	State  TargetState `json:"state"`
	Reason string      `json:"reason,omitempty"`
}

type Status struct {
	Cause      Cause           `json:"cause"`
	Stage      Stage           `json:"stage"`
	Generation work.Generation `json:"trustGeneration"`
	Emergency  bool            `json:"emergency"`
	CanAdvance bool            `json:"canAdvance"`
	Targets    []TargetStatus  `json:"targets"`
}

type JobKind string

const (
	ReapproveNode   JobKind = "recovery-node-reapproval"
	ReissueProvider JobKind = "recovery-provider-reissue"
)

type Job struct {
	Kind         JobKind
	Installation work.ID
	Generation   work.Generation
	Target       TargetRef
}

func (j Job) Valid() bool {
	if !j.Target.Valid() || j.Installation == (work.ID{}) || j.Generation == 0 {
		return false
	}
	switch j.Kind {
	case ReapproveNode:
		return j.Target.Kind == NodeTarget
	case ReissueProvider:
		return j.Target.Kind == ProviderTarget
	default:
		return false
	}
}
