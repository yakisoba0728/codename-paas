package docker

import (
	"crypto/sha256"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/client"
)

const (
	ownerLabel    = "codename.example/installation"
	orgLabel      = "codename.example/organization"
	targetLabel   = "codename.example/target"
	appLabel      = "codename.example/application"
	envLabel      = "codename.example/environment"
	resourceLabel = "codename.example/resource"
	revisionLabel = "codename.example/revision"
	claimLabel    = "codename.example/claim"
	genLabel      = "codename.example/generation"
	fenceLabel    = "codename.example/fence"
	digestLabel   = "codename.example/digest"
	portLabel     = "codename.example/port"
	specLabel     = "codename.example/spec"
)

func scope(input runtime.ResolvedPlacement) map[string]string {
	return map[string]string{
		ownerLabel:  input.Docker.InstallationID.String(),
		orgLabel:    input.Docker.OrganizationID.String(),
		targetLabel: input.Target.TargetID.String(),
		appLabel:    input.ApplicationID.String(),
		envLabel:    input.Docker.EnvironmentID.String(),
	}
}

func resourceLabels(input runtime.ResolvedPlacement) map[string]string {
	labels := scope(input)
	labels[resourceLabel] = input.Resource.ID.String()
	return labels
}

func volumeLabels(input runtime.ResolvedPlacement, claim work.ID) map[string]string {
	labels := resourceLabels(input)
	labels[claimLabel] = claim.String()
	return labels
}

func containerLabels(input runtime.ResolvedPlacement) map[string]string {
	labels := resourceLabels(input)
	labels[revisionLabel] = input.RevisionID.String()
	labels[genLabel] = strconv.FormatUint(uint64(input.Resource.Generation), 10)
	labels[fenceLabel] = strconv.FormatUint(uint64(input.Resource.Fence), 10)
	labels[digestLabel] = input.ImageDigest.String()
	labels[portLabel] = strconv.Itoa(int(input.Docker.Port))
	labels[specLabel] = specDigest(input)
	return labels
}

func specDigest(input runtime.ResolvedPlacement) string {
	fields := []string{imageReference(input), strconv.Itoa(int(input.Docker.Port))}
	for _, volume := range input.Docker.Volumes {
		fields = append(fields, volume.ClaimID.String(), volume.MountPath)
	}
	return work.Digest(sha256.Sum256([]byte(strings.Join(fields, "\x00")))).String()
}

func labelsMatch(actual, expected map[string]string) bool {
	for key, value := range expected {
		if actual[key] != value {
			return false
		}
	}
	return true
}

func labelFilters(labels map[string]string) client.Filters {
	filters := client.Filters{}
	for key, value := range labels {
		filters = filters.Add("label", key+"="+value)
	}
	return filters
}

func networkName(input runtime.ResolvedPlacement) string {
	return "cn-net-" + input.Docker.EnvironmentID.String() + "-" + input.ApplicationID.String()
}

func volumeName(claim work.ID) string { return "cn-vol-" + claim.String() }

func containerName(input runtime.ResolvedPlacement) string {
	return "cn-app-" + input.Resource.ID.String() + "-" + input.RevisionID.String()
}

func imageReference(input runtime.ResolvedPlacement) string {
	return input.Docker.Repository + "@sha256:" + input.ImageDigest.String()
}
