package runtime

import (
	"regexp"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

type DockerOperation uint8

const (
	DockerEnsure DockerOperation = iota + 1
	DockerStop
	DockerRetire
	DockerRemoveNetwork
	DockerRemoveVolume
)

// These local action kinds await a signed wire mapping.
const (
	actionDockerStop work.ActionKind = 0x8001 + iota
	actionDockerRemoveNetwork
	actionDockerRemoveVolume
)

type DockerPlacement struct {
	InstallationID ID
	OrganizationID ID
	EnvironmentID  ID
	Operation      DockerOperation
	Repository     string
	Port           uint16
	Replicas       uint32
	Volumes        []DockerVolume
}

type DockerVolume struct {
	ClaimID        ID
	PinnedTargetID ID
	MountPath      string
}

type DockerReplica struct {
	Resource    ResourceRef
	RevisionID  ID
	ImageDigest Digest
	Running     bool
	Address     string
	Port        uint16
}

type DockerAction struct {
	input ResolvedPlacement
	kind  work.ActionKind
}

var (
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*(:[0-9]{1,5})?(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)+$`)
	mountPattern      = regexp.MustCompile(`^/data(/[a-zA-Z0-9_-]+)*$`)
)

func NewDockerAction(input ResolvedPlacement) (DockerAction, error) {
	if !validDockerScope(input) {
		return DockerAction{}, errcode.RUN002
	}
	var kind work.ActionKind
	switch input.Docker.Operation {
	case DockerEnsure:
		kind = work.ActionEnsureRevision
		if !validDockerWorkload(input) {
			return DockerAction{}, errcode.RUN002
		}
	case DockerStop:
		kind = actionDockerStop
	case DockerRetire:
		kind = work.ActionRetireRevision
	case DockerRemoveNetwork:
		kind = actionDockerRemoveNetwork
	case DockerRemoveVolume:
		kind = actionDockerRemoveVolume
		if len(input.Docker.Volumes) != 1 || !validDockerVolumes(input) {
			return DockerAction{}, errcode.RUN002
		}
	default:
		return DockerAction{}, errcode.RUN001
	}
	if (input.Docker.Operation == DockerEnsure || input.Docker.Operation == DockerStop ||
		input.Docker.Operation == DockerRetire) && input.RevisionID == (ID{}) {
		return DockerAction{}, errcode.RUN002
	}
	return DockerAction{input: cloneDockerPlacement(input), kind: kind}, nil
}

func validDockerScope(input ResolvedPlacement) bool {
	spec := input.Docker
	return spec != nil && spec.InstallationID != (ID{}) && spec.OrganizationID != (ID{}) &&
		spec.EnvironmentID != (ID{}) && input.ApplicationID != (ID{}) &&
		input.Target.Kind == work.RuntimeDocker && input.Target.TargetID != (ID{}) &&
		input.Target.AgentID != (ID{}) && input.Resource.ID != (ID{}) &&
		input.Resource.Generation != 0 && input.Resource.Fence != 0
}

func validDockerWorkload(input ResolvedPlacement) bool {
	spec := input.Docker
	registry, _, _ := strings.Cut(spec.Repository, "/")
	explicit := strings.ContainsAny(registry, ".:") || registry == "localhost"
	return input.ImageDigest != (Digest{}) && len(spec.Repository) <= 255 && explicit &&
		repositoryPattern.MatchString(spec.Repository) && spec.Port != 0 && spec.Replicas > 0 &&
		(len(spec.Volumes) == 0 || spec.Replicas == 1) && validDockerVolumes(input)
}

func validDockerVolumes(input ResolvedPlacement) bool {
	spec := input.Docker
	if len(spec.Volumes) > 16 {
		return false
	}
	claims := make(map[ID]bool, len(spec.Volumes))
	for i, volume := range spec.Volumes {
		if volume.ClaimID == (ID{}) || claims[volume.ClaimID] ||
			volume.PinnedTargetID != input.Target.TargetID || len(volume.MountPath) > 128 ||
			!mountPattern.MatchString(volume.MountPath) {
			return false
		}
		for _, prior := range spec.Volumes[:i] {
			if pathContains(prior.MountPath, volume.MountPath) || pathContains(volume.MountPath, prior.MountPath) {
				return false
			}
		}
		claims[volume.ClaimID] = true
	}
	return true
}

func pathContains(parent, child string) bool {
	return parent == child || strings.HasPrefix(child, parent+"/")
}

func cloneDockerPlacement(input ResolvedPlacement) ResolvedPlacement {
	if input.Docker != nil {
		spec := *input.Docker
		spec.Volumes = slices.Clone(spec.Volumes)
		input.Docker = &spec
	}
	return input
}

func (a DockerAction) Kind() work.ActionKind        { return a.kind }
func (a DockerAction) Resource() ResourceRef        { return a.input.Resource }
func (a DockerAction) Placement() ResolvedPlacement { return cloneDockerPlacement(a.input) }
