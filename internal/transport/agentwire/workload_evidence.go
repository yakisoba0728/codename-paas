package agentwire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"math"
	"net/netip"
	"slices"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func WorkloadEvidenceFrame(observation *Observation) ([]byte, error) {
	return runtimeReportFrame(workloadEvidencePrefix, observation, runtimeReportMax)
}

func ReadWorkloadEvidenceFrame(frame []byte) ([]byte, bool) {
	return readRuntimeReportFrame(workloadEvidencePrefix, frame, runtimeReportMax)
}

// IsConnectorCandidate identifies the existing revision work fields of a candidate
// report without a Docker restart ordinal. Its caller must bind the peer role.
func IsConnectorCandidate(report *Observation) bool {
	if len(report.GetResources()) != 1 {
		return false
	}
	item := report.Resources[0]
	return item != nil && item.RestartOrdinal == nil && len(item.ImageDigest) == len(work.Digest{}) && item.RouteGeneration == nil
}

func ParseWorkloadEvidence(report *Observation, now time.Time) (runtime.WorkloadEvidence, error) {
	result, err := readWorkloadEvidence(report)
	if err != nil || result.ObservedAt.Before(now.Add(-30*time.Second)) || result.ObservedAt.After(now.Add(5*time.Second)) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	return result, nil
}

// DecodeWorkloadEvidence restores a stored readiness report and checks the node signature.
// The caller decides how old the report may be.
func DecodeWorkloadEvidence(preimage, signature []byte, key ed25519.PublicKey) (runtime.WorkloadEvidence, error) {
	report, err := workcodec.DecodeCommittedObservation(preimage, signature)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, preimage, signature) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	result, err := readWorkloadEvidence(report)
	result.Digest = sha256.Sum256(preimage)
	return result, err
}

func readWorkloadEvidence(report *Observation) (runtime.WorkloadEvidence, error) {
	if report.GetKubernetesInventory() != nil || len(report.GetResources()) != 1 ||
		report.GetObservedAt().CheckValid() != nil {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	item, proof := report.Resources[0], report.GetReportProof()
	if HasDockerServing(report) && (!validDockerServing(item) || !dockerCandidateProjection(item)) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	connector := IsConnectorCandidate(report)
	if proof == nil || proof.ReportSequence == 0 || proof.ReportSequence > math.MaxInt64 || proof.ReportSequence != report.Sequence ||
		proof.JournalCounter == 0 || proof.JournalCounter > math.MaxInt64 || !workloadEvidenceValid(item, report.ObservedGeneration, connector) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	result := runtime.WorkloadEvidence{
		Step: work.StepNumber(item.GetAppliedStep()), WorkDigest: work.Digest(item.AppliedWorkDigest), ImageDigest: work.Digest(item.ImageDigest),
		Generation: work.Generation(item.ResourceGeneration), Sequence: proof.ReportSequence, Counter: proof.JournalCounter,
		RestartOrdinal: item.GetRestartOrdinal(), ObservedAt: report.GetObservedAt().AsTime(),
		Connector: connector, Ready: item.Ready,
	}
	for field, data := range map[*work.ID]string{
		&result.Agent: proof.AgentId, &result.Session: proof.SessionId, &result.Operation: item.AppliedOperationId,
		&result.Resource: item.ResourceId, &result.Revision: item.RevisionId,
	} {
		id, err := work.ParseID(data)
		if err != nil || id == (work.ID{}) {
			return runtime.WorkloadEvidence{}, ErrFrame
		}
		*field = id
	}
	if result.ImageDigest == (work.Digest{}) || result.WorkDigest == (work.Digest{}) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	if connector && item.PrivateUplink != "" {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	if item.PrivateUplink != "" {
		uplink, err := netip.ParseAddrPort(item.PrivateUplink)
		if err != nil || uplink.String() != item.PrivateUplink {
			return runtime.WorkloadEvidence{}, ErrFrame
		}
		result.Uplink = uplink
	}
	return result, nil
}

// dockerCandidateProjection checks a Docker workload report against the
// instances it lists. A ready report projects exactly one listed instance. An
// unready candidate may still run behind its failing probe: when it is listed
// it must project that instance, and a candidate that stopped is not listed.
func dockerCandidateProjection(item *agentv1.ResourceObservation) bool {
	if item.Ready || item.RestartOrdinal == nil {
		return dockerReadyProjection(item)
	}
	for _, seen := range item.DockerServingRevisions {
		if seen.RevisionId == item.RevisionId && seen.GetRestartOrdinal() == *item.RestartOrdinal {
			return dockerReadyProjection(item)
		}
	}
	return true
}

// workloadEvidenceValid accepts a report bound to applied work. A Docker report
// is ready or not as its READY condition says. A ready report also needs a
// reachable data path and no memory kill. An unready report is kept as the
// signed sign of a failing app, a memory kill included, since the app exceeded
// the limits it declared (E2E-06 R-1, failed-candidate follow-up R-6).
func workloadEvidenceValid(item *agentv1.ResourceObservation, generation uint64, connector bool) bool {
	if item == nil || (item.GetOomKilled() && (connector || item.Ready)) || item.AppliedStep == nil || *item.AppliedStep > math.MaxInt32 ||
		generation == 0 || generation > math.MaxInt64 || item.ResourceGeneration != generation ||
		len(item.AppliedWorkDigest) != len(work.Digest{}) || len(item.ImageDigest) != len(work.Digest{}) ||
		slices.Contains(item.Conditions, agentv1.ResourceCondition_RESOURCE_CONDITION_MISSING) ||
		slices.Contains(item.Conditions, agentv1.ResourceCondition_RESOURCE_CONDITION_ISOLATION_DEGRADED) {
		return false
	}
	condition := slices.Contains(item.Conditions, agentv1.ResourceCondition_RESOURCE_CONDITION_READY)
	if connector {
		return item.Ready == condition && item.DataReachable == item.Ready
	}
	if item.RestartOrdinal == nil || *item.RestartOrdinal > math.MaxInt64 || item.Ready != condition {
		return false
	}
	return !item.Ready || item.DataReachable
}
