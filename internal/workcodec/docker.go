package workcodec

import (
	"math"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	ServerTarget            = agentv1.TargetKind_TARGET_KIND_SERVER
	WorkloadRole            = agentv1.AgentRole_AGENT_ROLE_WORKLOAD
	dockerRevision          = work.DockerRevisionCapability
	DockerServingCapability = "docker-serving-revisions"
)

func DockerCompatibility() Compatibility {
	return Compatibility{Version: HeldRetryWorkloadVersion, Protocol: 1, MinProtocol: 1, JournalSchema: 1, Capabilities: []string{dockerRevision, work.CapabilityRestart, DockerServingCapability}}
}

func DockerActions() map[work.ActionKind]ActionRequirement {
	requirement := ActionRequirement{Version: "0.1.0", Capability: dockerRevision}
	return map[work.ActionKind]ActionRequirement{work.ActionEnsureRevision: requirement, work.ActionRetireRevision: requirement}
}

type DockerRevision = agentv1.EnsureRevision
type WorkloadSettings = agentv1.WorkloadSettings

type DockerRevisionInput struct {
	PullVersion                               work.ID
	Application, Service, Revision, Placement work.ID
	Slot                                      uint32
	Repository                                string
	ImageDigest                               work.Digest
	Port                                      uint32
	RestartOrdinal                            uint64
	Secrets                                   []work.RuntimeSecret
}

func PrepareDockerRevision(input DockerRevisionInput) (SignerInput, []byte, error) {
	if !work.ValidRuntimeSecrets(input.Secrets) {
		return SignerInput{}, nil, ErrNonCanonical
	}
	message := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: &agentv1.EnsureRevision{
		ApplicationId: input.Application.String(), ServiceId: input.Service.String(), RevisionId: input.Revision.String(),
		PlacementId: input.Placement.String(), Slot: input.Slot, RestartOrdinal: input.RestartOrdinal,
		Image: &agentv1.ImageReference{Repository: input.Repository, Digest: input.ImageDigest[:]},
		Ports: []*agentv1.ServicePort{{Name: "http", Port: input.Port, Protocol: "tcp"}},
	}}}
	for _, ref := range input.Secrets {
		message.GetEnsureRevision().Secrets = append(message.GetEnsureRevision().Secrets, runtimeSecretReference(ref))
	}
	if input.PullVersion != (work.ID{}) {
		message.GetEnsureRevision().GetImage().CredentialVersionId = input.PullVersion.String()
	}
	raw, err := Canonical(message)
	if err != nil {
		return SignerInput{}, nil, err
	}
	parsed, err := DecodeSignerInput(raw)
	return parsed, raw, err
}

type DockerRetirementInput struct {
	Application, Service, Revision work.ID
	RestartOrdinal                 uint64
	DrainTimeout                   time.Duration
}

// PrepareDockerRetirement drains, stops and removes one instance of a revision.
func PrepareDockerRetirement(input DockerRetirementInput) (SignerInput, []byte, error) {
	seconds := input.DrainTimeout / time.Second
	if seconds <= 0 || seconds > math.MaxUint32 || input.DrainTimeout%time.Second != 0 {
		return SignerInput{}, nil, ErrNonCanonical
	}
	message := &agentv1.WorkInput{Action: &agentv1.WorkInput_RetireRevision{RetireRevision: &agentv1.RetireRevision{
		ApplicationId: input.Application.String(), ServiceId: input.Service.String(), RevisionId: input.Revision.String(),
		DrainTimeoutSeconds: uint32(seconds), RestartOrdinal: input.RestartOrdinal,
	}}}
	raw, err := Canonical(message)
	if err != nil {
		return SignerInput{}, nil, err
	}
	parsed, err := DecodeSignerInput(raw)
	return parsed, raw, err
}
