package agentwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/netip"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const DockerServingCapability = workcodec.DockerServingCapability

type DockerServingRevision = agentv1.DockerServingRevision

func DockerServingInstanceDigest(seen *DockerServingRevision) (work.Digest, error) {
	binding := workcodec.Clone(seen)
	binding.AppliedWork = nil
	data, err := Encode(binding)
	if err != nil {
		return work.Digest{}, err
	}
	return sha256.Sum256(data), nil
}

func HasDockerServing(report *Observation) bool {
	return len(report.GetResources()) == 1 && len(report.GetResources()[0].GetDockerServingRevisions()) > 0
}

func dockerServingRevisions(replicas []runtime.DockerReplica, applied runtime.AppliedResource) []*agentv1.DockerServingRevision {
	var result []*agentv1.DockerServingRevision
	for _, replica := range replicas {
		if !replica.Running {
			continue
		}
		seen := &agentv1.DockerServingRevision{InstanceId: replica.InstanceID, RevisionId: replica.RevisionID.String(),
			AppliedGeneration: uint64(replica.Resource.Generation), RestartOrdinal: new(replica.RestartOrdinal),
			PrivateUplink: replica.Uplink.String(), ImageDigest: replica.ImageDigest[:], SpecDigest: replica.SpecDigest[:],
			PlacementId: replica.PlacementID.String(), Slot: replica.Slot}
		if applied.OperationID != (work.ID{}) && applied.WorkDigest != (work.Digest{}) &&
			replica.RevisionID == applied.RevisionID && replica.RestartOrdinal == applied.RestartOrdinal &&
			replica.Resource.Generation == applied.Generation {
			seen.AppliedWork = &agentv1.DockerAppliedWorkRef{OperationId: applied.OperationID.String(), Step: uint32(applied.Step), WorkDigest: applied.WorkDigest[:]}
		}
		if !validDockerInstance(seen) {
			return nil
		}
		result = append(result, seen)
	}
	if len(result) > 32 {
		return nil
	}
	return result
}

func validDockerServing(item *agentv1.ResourceObservation) bool {
	if item.RouteGeneration != nil || item.RouteTransitionEvidence != nil || item.RouteAddressEvidence != nil ||
		len(item.DockerServingRevisions) == 0 || len(item.DockerServingRevisions) > 32 {
		return false
	}
	instances := make(map[string]bool, len(item.DockerServingRevisions))
	for _, seen := range item.DockerServingRevisions {
		if !validDockerInstance(seen) || instances[seen.InstanceId] {
			return false
		}
		instances[seen.InstanceId] = true
	}
	return true
}

func validDockerInstance(seen *agentv1.DockerServingRevision) bool {
	if seen == nil || len(seen.InstanceId) != 64 || !validReportID(seen.RevisionId) || !validReportID(seen.PlacementId) ||
		seen.AppliedGeneration == 0 || seen.AppliedGeneration > math.MaxInt64 || seen.RestartOrdinal == nil ||
		seen.GetRestartOrdinal() > math.MaxInt64 || seen.Slot == 0 || seen.Slot > 500 ||
		!validReportDigest(seen.ImageDigest) || !validReportDigest(seen.SpecDigest) {
		return false
	}
	id, err := hex.DecodeString(seen.InstanceId)
	uplink, addrErr := netip.ParseAddrPort(seen.PrivateUplink)
	if err != nil || hex.EncodeToString(id) != seen.InstanceId || addrErr != nil || uplink.String() != seen.PrivateUplink ||
		!validate.PrivateBackendIP(uplink.Addr()) || uplink.Port() == 0 {
		return false
	}
	ref := seen.AppliedWork
	return ref == nil || validReportID(ref.OperationId) && ref.Step <= math.MaxInt32 && validReportDigest(ref.WorkDigest)
}

func validReportID(value string) bool {
	id, err := work.ParseID(value)
	return err == nil && id != (work.ID{}) && id.String() == value
}

func validReportDigest(value []byte) bool {
	return len(value) == len(work.Digest{}) && work.Digest(value) != (work.Digest{})
}

// The existing readiness projection must describe one instance in the same signed set.
func dockerReadyProjection(item *agentv1.ResourceObservation) bool {
	if item.RestartOrdinal == nil {
		return false
	}
	matches := 0
	for _, seen := range item.DockerServingRevisions {
		if seen.RevisionId == item.RevisionId && seen.GetRestartOrdinal() == *item.RestartOrdinal &&
			seen.PrivateUplink == item.PrivateUplink && bytes.Equal(seen.ImageDigest, item.ImageDigest) &&
			bytes.Equal(seen.SpecDigest, item.SpecDigest) {
			if ref := seen.AppliedWork; ref != nil && (ref.OperationId != item.AppliedOperationId ||
				ref.Step != item.GetAppliedStep() || !bytes.Equal(ref.WorkDigest, item.AppliedWorkDigest)) {
				return false
			}
			matches++
		}
	}
	return matches == 1
}
