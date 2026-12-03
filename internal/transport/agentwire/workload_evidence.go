package agentwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"math"
	"slices"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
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
	if report.GetKubernetesInventory() != nil || len(report.GetResources()) != 1 ||
		report.GetObservedAt().CheckValid() != nil {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	at := report.GetObservedAt().AsTime()
	item, proof := report.Resources[0], report.GetReportProof()
	if at.Before(now.Add(-30*time.Second)) || at.After(now.Add(5*time.Second)) || proof == nil ||
		proof.ReportSequence == 0 || proof.ReportSequence > math.MaxInt64 || proof.ReportSequence != report.Sequence ||
		proof.JournalCounter == 0 || proof.JournalCounter > math.MaxInt64 || !workloadEvidenceReady(item, report.ObservedGeneration) {
		return runtime.WorkloadEvidence{}, ErrFrame
	}
	result := runtime.WorkloadEvidence{
		Step: work.StepNumber(item.GetAppliedStep()), WorkDigest: work.Digest(item.AppliedWorkDigest), ImageDigest: work.Digest(item.ImageDigest),
		Generation: work.Generation(item.ResourceGeneration), Sequence: proof.ReportSequence, Counter: proof.JournalCounter,
		RestartOrdinal: item.GetRestartOrdinal(), ObservedAt: at,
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

func VerifyWorkloadEvidence(report *Observation, key ed25519.PublicKey) (work.Digest, error) {
	input, err := SigningInput(report)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, input, report.GetReportProof().GetSignature()) {
		return work.Digest{}, ErrFrame
	}
	return sha256.Sum256(input), nil
}
