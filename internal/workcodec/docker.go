package workcodec

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	ServerTarget   = agentv1.TargetKind_TARGET_KIND_SERVER
	WorkloadRole   = agentv1.AgentRole_AGENT_ROLE_WORKLOAD
	dockerRevision = "docker.ensure-revision"
)

func DockerCompatibility() Compatibility {
	return Compatibility{Version: "0.1.0", Protocol: 1, MinProtocol: 1, JournalSchema: 1, Capabilities: []string{dockerRevision, work.CapabilityRestart}}
}

func DockerActions() map[work.ActionKind]ActionRequirement {
	return map[work.ActionKind]ActionRequirement{work.ActionEnsureRevision: {Version: "0.1.0", Capability: dockerRevision}}
}

type DockerRevision = agentv1.EnsureRevision
type WorkloadSettings = agentv1.WorkloadSettings

type DockerRevisionInput struct {
	Application, Service, Revision, Placement work.ID
	Slot                                      uint32
	Repository                                string
	ImageDigest                               work.Digest
	Port                                      uint32
	RestartOrdinal                            uint64
}

func PrepareDockerRevision(input DockerRevisionInput) (SignerInput, []byte, error) {
	message := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: &agentv1.EnsureRevision{
		ApplicationId: input.Application.String(), ServiceId: input.Service.String(), RevisionId: input.Revision.String(),
		PlacementId: input.Placement.String(), Slot: input.Slot, RestartOrdinal: input.RestartOrdinal,
		Image: &agentv1.ImageReference{Repository: input.Repository, Digest: input.ImageDigest[:]},
		Ports: []*agentv1.ServicePort{{Name: "http", Port: input.Port, Protocol: "tcp"}},
	}}}
	raw, err := Canonical(message)
	if err != nil {
		return SignerInput{}, nil, err
	}
	parsed, err := DecodeSignerInput(raw)
	return parsed, raw, err
}
