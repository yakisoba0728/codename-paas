package agentwire

import (
	"bytes"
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

const workloadEvidenceMax = 4096

var workloadEvidencePrefix = []byte{0, 255}

func WorkloadEvidenceFrame(observation *Observation) ([]byte, error) {
	data, err := Encode(observation)
	if err != nil || len(data) > workloadEvidenceMax {
		return nil, ErrFrame
	}
	return append(slices.Clone(workloadEvidencePrefix), data...), nil
}

func ReadWorkloadEvidenceFrame(frame []byte) ([]byte, bool) {
	body, found := bytes.CutPrefix(frame, workloadEvidencePrefix)
	if len(body) > workloadEvidenceMax {
		return nil, found
	}
	return body, found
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
	if proof == nil || proof.ReportSequence == 0 || proof.ReportSequence > math.MaxInt64 || proof.ReportSequence != report.Sequence ||
		proof.JournalCounter == 0 || proof.JournalCounter > math.MaxInt64 || !workloadEvidenceReady(item, report.ObservedGeneration) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	result := runtime.WorkloadEvidence{
		Step: work.StepNumber(item.GetAppliedStep()), WorkDigest: work.Digest(item.AppliedWorkDigest), ImageDigest: work.Digest(item.ImageDigest),
		Generation: work.Generation(item.ResourceGeneration), Sequence: proof.ReportSequence, Counter: proof.JournalCounter,
		RestartOrdinal: item.GetRestartOrdinal(), ObservedAt: report.GetObservedAt().AsTime(),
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
	if item.PrivateUplink != "" {
		uplink, err := netip.ParseAddrPort(item.PrivateUplink)
		if err != nil || uplink.String() != item.PrivateUplink {
			return runtime.WorkloadEvidence{}, ErrFrame
		}
		result.Uplink = uplink
	}
	return result, nil
}

func workloadEvidenceReady(item *agentv1.ResourceObservation, generation uint64) bool {
	return item.GetReady() && item.GetDataReachable() && !item.GetOomKilled() && item.AppliedStep != nil &&
		*item.AppliedStep <= math.MaxInt32 && item.RestartOrdinal != nil && *item.RestartOrdinal <= math.MaxInt64 &&
		generation > 0 && generation <= math.MaxInt64 && item.ResourceGeneration == generation &&
		len(item.AppliedWorkDigest) == len(work.Digest{}) && len(item.ImageDigest) == len(work.Digest{}) &&
		slices.Contains(item.Conditions, agentv1.ResourceCondition_RESOURCE_CONDITION_READY) &&
		!slices.Contains(item.Conditions, agentv1.ResourceCondition_RESOURCE_CONDITION_MISSING) &&
		!slices.Contains(item.Conditions, agentv1.ResourceCondition_RESOURCE_CONDITION_ISOLATION_DEGRADED)
}

// VerifyWorkloadEvidence returns the signing preimage the node key covers.
func VerifyWorkloadEvidence(report *Observation, key ed25519.PublicKey) ([]byte, error) {
	input, err := SigningInput(report)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, input, report.GetReportProof().GetSignature()) {
		return nil, ErrFrame
	}
	return input, nil
}
