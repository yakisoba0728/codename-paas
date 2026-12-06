package runtime

import (
	"crypto/sha256"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

type DockerOperation uint8

const (
	DockerEnsure DockerOperation = 1
	DockerRetire DockerOperation = 3
)

// WorkloadUID and WorkloadGID are shared by the restricted Docker and K profiles.
const (
	WorkloadUID        = 10000
	WorkloadGID        = 10000
	WorkloadEntrypoint = "/usr/local/bin/codename-entrypoint"
	WorkloadSecretDir  = "/run/secrets"
)

type DockerPlacement struct {
	PlacementID    ID
	Slot           uint32
	InstallationID ID
	OrganizationID ID
	EnvironmentID  ID
	Operation      DockerOperation
	Repository     string
	Pull           DockerImagePull
	Secrets        []work.RuntimeSecret
	SecretScope    DockerSecretScope
	Port           uint16
	Replicas       uint32
	Volumes        []DockerVolume
	Availability   string
	FixedPort      uint16
	Readiness      BackendHealth
	DrainTimeout   time.Duration
}

type DockerSecretScope struct {
	Project           ID
	Trust, Enrollment work.Generation
}

type DockerImagePull struct {
	Project, Version  ID
	ImageReference    Digest
	Trust, Enrollment work.Generation
}

type DockerVolume struct {
	ClaimID        ID
	PinnedTargetID ID
	MountPath      string
}

type DockerReplica struct {
	InstanceID     string
	PlacementID    ID
	Slot           uint32
	Resource       ResourceRef
	RevisionID     ID
	ImageDigest    Digest
	SpecDigest     Digest
	RestartOrdinal uint64
	Uplink         netip.AddrPort
	Running        bool
	Address        string
	Port           uint16
}

type DockerAction struct {
	input ResolvedPlacement
	kind  work.ActionKind
}

func NewDockerAction(input ResolvedPlacement) (DockerAction, error) {
	if !validDockerScope(input) {
		return DockerAction{}, errcode.RUN002
	}
	var kind work.ActionKind
	switch input.Docker.Operation {
	case DockerEnsure:
		kind = work.ActionEnsureRevision
		if input.Docker.DrainTimeout != 0 || !validDockerWorkload(input) {
			return DockerAction{}, errcode.RUN002
		}
	case DockerRetire:
		if input.Docker.DrainTimeout < 0 || input.Docker.DrainTimeout > time.Hour {
			return DockerAction{}, errcode.RUN002
		}
		kind = work.ActionRetireRevision
	default:
		return DockerAction{}, errcode.RUN001
	}
	if input.RevisionID == (ID{}) {
		return DockerAction{}, errcode.RUN002
	}
	return DockerAction{input: cloneDockerPlacement(input), kind: kind}, nil
}

func validDockerScope(input ResolvedPlacement) bool {
	spec := input.Docker
	return input.Target.Kind == work.RuntimeDocker && input.ValidRuntimePlacement() && spec.InstallationID != (ID{}) &&
		spec.OrganizationID != (ID{}) && spec.EnvironmentID != (ID{}) && input.ApplicationID != (ID{})
}

func (p DockerPlacement) StopBeforeStart() bool {
	return RestartInterruption(p.Availability, p.FixedPort != 0, len(p.Volumes) != 0) != ""
}

// RestartInterruption is shared by plan review and the runtime replacement order.
func RestartInterruption(availability string, fixedPort, volume bool) string {
	switch {
	case availability == "singleton":
		return "singleton"
	case availability == "stateful":
		return "stateful"
	case fixedPort:
		return "fixed-port"
	case volume:
		return "single-writer-volume"
	default:
		return ""
	}
}

func validDockerWorkload(input ResolvedPlacement) bool {
	spec := input.Docker
	return input.ImageDigest != (Digest{}) && validate.OCIRepository(spec.Repository) && spec.Pull.valid() &&
		spec.Port != 0 && spec.Replicas == 1 && ValidDockerVolumes(input) && validDockerSecrets(spec)
}

func validDockerSecrets(spec *DockerPlacement) bool {
	if len(spec.Secrets) == 0 {
		return spec.SecretScope == (DockerSecretScope{})
	}
	scope := spec.SecretScope
	return scope.Project != (ID{}) && scope.Trust != 0 && scope.Enrollment != 0 &&
		!spec.StopBeforeStart() && work.ValidRuntimeSecrets(spec.Secrets)
}

func (p DockerImagePull) valid() bool {
	return p == (DockerImagePull{}) || p.Project != (ID{}) && p.Version != (ID{}) &&
		p.ImageReference != (Digest{}) && p.Trust != 0 && p.Enrollment != 0
}

// ValidDockerVolumes is also used by the planner to classify invalid mount inputs.
func ValidDockerVolumes(input ResolvedPlacement) bool {
	spec := input.Docker
	if spec == nil || len(spec.Volumes) > 16 {
		return false
	}
	claims := make(map[ID]bool, len(spec.Volumes))
	for i, volume := range spec.Volumes {
		if volume.ClaimID == (ID{}) || claims[volume.ClaimID] ||
			volume.PinnedTargetID != input.Target.TargetID || !validMountPath(volume.MountPath) {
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

func validMountPath(value string) bool {
	if !strings.HasPrefix(value, "/") || value == "/" || path.Clean(value) != value ||
		validate.Text(value, 128) != nil || strings.Contains(value, "\\") {
		return false
	}
	for _, denied := range []string{"/proc", "/sys", "/dev", "/run/secrets", WorkloadEntrypoint} {
		if pathContains(denied, value) || pathContains(value, denied) {
			return false
		}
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
		spec.Secrets = slices.Clone(spec.Secrets)
		input.Docker = &spec
	}
	return input
}

func (a DockerAction) Kind() work.ActionKind        { return a.kind }
func (a DockerAction) Resource() ResourceRef        { return a.input.Resource }
func (a DockerAction) Placement() ResolvedPlacement { return cloneDockerPlacement(a.input) }

// DockerSpecDigest describes the immutable runtime specification shared by the worker and its verifier.
func DockerSpecDigest(repository string, image Digest, port uint16, ordinal uint64, fixedPort uint16, volumes []DockerVolume) Digest {
	fields := []string{repository + "@sha256:" + image.String(), strconv.Itoa(int(port))}
	for _, volume := range volumes {
		fields = append(fields, volume.ClaimID.String(), volume.MountPath)
	}
	if ordinal != 0 {
		fields = append(fields, "restart_ordinal", strconv.FormatUint(ordinal, 10))
	}
	if fixedPort != 0 {
		fields = append(fields, "fixed_port", strconv.Itoa(int(fixedPort)))
	}
	return sha256.Sum256([]byte(strings.Join(fields, "\x00")))
}
