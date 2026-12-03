package agentwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const runtimeReportMax = 4096

// Runtime reports share the inbox under tag zero with a second byte no inventory serial length can take.
var (
	workloadEvidencePrefix    = []byte{0, 255}
	resourceObservationPrefix = []byte{0, 254}
)

func runtimeReportFrame(prefix []byte, observation *Observation) ([]byte, error) {
	data, err := Encode(observation)
	if err != nil || len(data) > runtimeReportMax {
		return nil, ErrFrame
	}
	return append(slices.Clone(prefix), data...), nil
}

func readRuntimeReportFrame(prefix, frame []byte) ([]byte, bool) {
	body, found := bytes.CutPrefix(frame, prefix)
	if len(body) > runtimeReportMax {
		return nil, found
	}
	return body, found
}

// VerifiedReportInput returns the signing input only when the node key signed it.
func VerifiedReportInput(report *Observation, key ed25519.PublicKey) ([]byte, error) {
	input, err := SigningInput(report)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, input, report.GetReportProof().GetSignature()) {
		return nil, ErrFrame
	}
	return input, nil
}

func ResourceObservationFrame(observation *Observation) ([]byte, error) {
	return runtimeReportFrame(resourceObservationPrefix, observation)
}

func ReadResourceObservationFrame(frame []byte) ([]byte, bool) {
	return readRuntimeReportFrame(resourceObservationPrefix, frame)
}

// ErrReportTime marks a well-formed report that waited too long or carries a future time.
var ErrReportTime = errors.New("resource observation outside freshness window")

func ParseResourceObservation(report *Observation, now time.Time) (runtime.ResourceReport, error) {
	proof := report.GetReportProof()
	if report.GetKubernetesInventory() != nil || len(report.GetResources()) != 1 || len(report.GetCapabilities()) != 0 ||
		report.GetObservedAt().CheckValid() != nil || proof == nil ||
		proof.ReportSequence == 0 || proof.ReportSequence > math.MaxInt64 || proof.ReportSequence != report.Sequence ||
		proof.JournalCounter == 0 || proof.JournalCounter > math.MaxInt64 {
		return runtime.ResourceReport{}, ErrFrame
	}
	item, at := report.Resources[0], report.ObservedAt.AsTime()
	if item.GetResourceGeneration() == 0 || item.ResourceGeneration > math.MaxInt64 || item.ResourceGeneration != report.ObservedGeneration {
		return runtime.ResourceReport{}, ErrFrame
	}
	if at.After(now.Add(10*time.Second)) || now.Sub(at) > runtime.KubernetesInventoryMaxAge {
		return runtime.ResourceReport{}, ErrReportTime
	}
	result := runtime.ResourceReport{Generation: work.Generation(item.ResourceGeneration), Sequence: proof.ReportSequence,
		Counter: proof.JournalCounter, ObservedAt: at}
	for field, data := range map[*work.ID]string{
		&result.Agent: proof.AgentId, &result.Session: proof.SessionId, &result.Resource: item.ResourceId, &result.Revision: item.RevisionId,
	} {
		if field == &result.Revision && data == "" {
			continue
		}
		id, err := work.ParseID(data)
		if err != nil || id == (work.ID{}) {
			return runtime.ResourceReport{}, ErrFrame
		}
		*field = id
	}
	if item.RouteGeneration != nil {
		operation, err := work.ParseID(item.AppliedOperationId)
		if err != nil || operation == (work.ID{}) || item.AppliedStep == nil || item.GetAppliedStep() > math.MaxInt32 ||
			len(item.AppliedWorkDigest) != len(work.Digest{}) || work.Digest(item.AppliedWorkDigest) == (work.Digest{}) ||
			item.GetRouteGeneration() != item.ResourceGeneration || result.Revision != (work.ID{}) || item.RouteAddressEvidence != nil {
			return runtime.ResourceReport{}, ErrFrame
		}
		result.Route = &runtime.AppliedResource{OperationID: operation, Step: work.StepNumber(item.GetAppliedStep()),
			Generation: result.Generation, WorkDigest: work.Digest(item.AppliedWorkDigest)}
	}
	return result, nil
}

// ResourceObservationDigest is equal for reports of unchanged state across sessions and report times.
func ResourceObservationDigest(report *Observation) (work.Digest, error) {
	stable := workcodec.Clone(report)
	stable.Sequence, stable.ObservedAt, stable.ReportProof = 0, nil, nil
	data, err := workcodec.Canonical(stable)
	if err != nil {
		return work.Digest{}, ErrFrame
	}
	return sha256.Sum256(data), nil
}

// SignedResourceObservation is the stored form of a node report: the projection callers
// search, and the signing input and signature the signer verifies before it trusts the projection.
func SignedResourceObservation(report *Observation) (runtime.SignedResourceReport, error) {
	input, err := SigningInput(report)
	if err != nil || len(report.GetResources()) != 1 {
		return runtime.SignedResourceReport{}, ErrFrame
	}
	content, err := ResourceObservationDigest(report)
	if err != nil {
		return runtime.SignedResourceReport{}, err
	}
	projection, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(report.Resources[0])
	if err != nil {
		return runtime.SignedResourceReport{}, ErrFrame
	}
	proof := report.GetReportProof()
	return runtime.SignedResourceReport{Observation: projection, SigningBytes: input, Signature: proof.GetSignature(),
		ContentDigest: content, KeyID: proof.GetKeyId()}, nil
}
