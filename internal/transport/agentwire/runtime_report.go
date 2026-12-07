package agentwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"slices"
	"strconv"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	ResourceObservationMinInterval = 5 * time.Second
	ResourceObservationRefresh     = time.Minute

	runtimeReportMax       = 4096
	resourceObservationMax = 8192
	dockerServingReportMax = 16384
)

// Runtime reports share the inbox under tag zero with a second byte no inventory serial length can take.
var (
	workloadEvidencePrefix    = []byte{0, 255}
	resourceObservationPrefix = []byte{0, 254}
)

func runtimeReportFrame(prefix []byte, observation *Observation, limit int) ([]byte, error) {
	data, err := Encode(observation)
	if err != nil || len(data) > limit {
		return nil, ErrFrame
	}
	return append(slices.Clone(prefix), data...), nil
}

func readRuntimeReportFrame(prefix, frame []byte, limit int) ([]byte, bool) {
	body, found := bytes.CutPrefix(frame, prefix)
	if len(body) > limit {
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
	limit := runtimeReportMax
	if HasDockerServing(observation) {
		limit = dockerServingReportMax
	} else if hasRouteTransition(observation) {
		limit = resourceObservationMax
	}
	return runtimeReportFrame(resourceObservationPrefix, observation, limit)
}

func ReadResourceObservationFrame(frame []byte) ([]byte, bool) {
	body, found := readRuntimeReportFrame(resourceObservationPrefix, frame, dockerServingReportMax)
	if len(body) > runtimeReportMax {
		decoded := new(Observation)
		if Decode(body, decoded) != nil ||
			(!HasDockerServing(decoded) && (len(body) > resourceObservationMax || !hasRouteTransition(decoded))) {
			return nil, found
		}
	}
	return body, found
}

func hasRouteTransition(observation *Observation) bool {
	return len(observation.GetResources()) == 1 && observation.GetResources()[0].GetRouteTransitionEvidence() != nil
}

// ErrReportTime marks a well-formed report that waited too long or carries a future time.
var ErrReportTime = errors.New("resource observation outside freshness window")

func ParseResourceObservation(report *Observation, now time.Time) (runtime.ResourceReport, error) {
	proof := report.GetReportProof()
	if report.GetKubernetesInventory() != nil || len(report.GetResources()) != 1 || len(report.GetCapabilities()) != 0 ||
		report.GetObservedAt().CheckValid() != nil || proof == nil ||
		proof.ReportSequence == 0 || proof.ReportSequence > math.MaxInt64 || proof.ReportSequence != report.Sequence ||
		proof.JournalCounter > math.MaxInt64 {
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
	if err := parseRouteReport(item, &result); err != nil {
		return runtime.ResourceReport{}, err
	}
	if HasDockerServing(report) {
		if !validDockerServing(item) {
			return runtime.ResourceReport{}, ErrFrame
		}
		result.DockerServing = true
	}
	if proof.JournalCounter == 0 && !validEmptyJournalObservation(report, item, result) {
		return runtime.ResourceReport{}, ErrFrame
	}
	return result, nil
}

func validEmptyJournalObservation(report *Observation, item *agentv1.ResourceObservation, result runtime.ResourceReport) bool {
	if result.Route != nil || item.AppliedOperationId != "" || item.AppliedStep != nil || len(item.AppliedWorkDigest) != 0 {
		return false
	}
	return result.DockerServing || result.RouteTransition != nil || result.Revision != (work.ID{}) && IsServingResourceObservation(report)
}

func parseRouteReport(item *agentv1.ResourceObservation, result *runtime.ResourceReport) error {
	if evidence := item.GetRouteTransitionEvidence(); evidence != nil {
		digest, err := validateRouteTransitionObservation(item, evidence)
		if err != nil {
			return err
		}
		group, _ := work.ParseID(evidence.GetGroupId())
		result.RouteTransition = &runtime.RouteTransitionReport{Group: group, Hostname: evidence.GetHostname(), Digest: digest}
	}
	if item.RouteGeneration != nil {
		if item.GetRouteGeneration() != item.ResourceGeneration || item.RevisionId != "" || item.RouteAddressEvidence != nil {
			return ErrFrame
		}
		hasApplied := item.AppliedOperationId != "" || item.AppliedStep != nil || len(item.AppliedWorkDigest) != 0
		if hasApplied || result.RouteTransition == nil {
			operation, err := work.ParseID(item.AppliedOperationId)
			if err != nil || operation == (work.ID{}) || item.AppliedStep == nil || item.GetAppliedStep() > math.MaxInt32 ||
				len(item.AppliedWorkDigest) != len(work.Digest{}) || work.Digest(item.AppliedWorkDigest) == (work.Digest{}) {
				return ErrFrame
			}
			result.Route = &runtime.AppliedResource{OperationID: operation, Step: work.StepNumber(item.GetAppliedStep()),
				Generation: result.Generation, WorkDigest: work.Digest(item.AppliedWorkDigest)}
		}
		if ready := item.GetPublicReadyAt(); ready != nil {
			if ready.CheckValid() != nil {
				return ErrFrame
			}
			result.RouteReady = true
		}
	}
	return parseServingCertificate(item, result)
}

// parseServingCertificate accepts the verified leaf only on a route report.
func parseServingCertificate(item *agentv1.ResourceObservation, result *runtime.ResourceReport) error {
	served := item.GetServingCertificate()
	if served == nil {
		return nil
	}
	if item.RouteGeneration == nil || len(served.GetLeafSha256()) != len(work.Digest{}) ||
		work.Digest(served.GetLeafSha256()) == (work.Digest{}) || served.GetNotAfter().CheckValid() != nil ||
		!validate.ApplicationHostname(served.GetServerName()) {
		return ErrFrame
	}
	result.Certificate = &runtime.ServingCertificate{LeafSHA256: work.Digest(served.GetLeafSha256()),
		NotAfter: served.GetNotAfter().AsTime(), ServerName: runtime.ApprovedHostname(served.GetServerName())}
	return nil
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

// ResourceReportCadenceDigest refreshes otherwise unchanged serving evidence
// when a new work receipt advances the journal counter.
func ResourceReportCadenceDigest(report *Observation, counter uint64) (work.Digest, error) {
	digest, err := ResourceObservationDigest(report)
	if err != nil {
		return work.Digest{}, err
	}
	var input [len(work.Digest{}) + 8]byte
	copy(input[:], digest[:])
	binary.BigEndian.PutUint64(input[len(digest):], counter)
	return sha256.Sum256(input[:]), nil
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

// Ready endpoints are a subset of the signed route configuration.
func validateRouteTransitionObservation(item *agentv1.ResourceObservation, evidence *workcodec.RouteTransitionEvidence) (work.Digest, error) {
	if evidence.GetRouteId() != item.GetResourceId() || item.RouteGeneration == nil ||
		evidence.GetRouteGeneration() != item.GetRouteGeneration() {
		return work.Digest{}, ErrFrame
	}
	digest, err := workcodec.RouteTransitionDigest(evidence)
	if err != nil {
		return work.Digest{}, ErrFrame
	}
	configured := make(map[string]bool, len(evidence.GetBackends()))
	for _, backend := range evidence.GetBackends() {
		endpoint := net.JoinHostPort(backend.GetPrivateAddress(), strconv.FormatUint(uint64(backend.GetPort()), 10))
		configured[endpoint] = true
	}
	for _, endpoint := range item.GetReadyEdgeBackends() {
		if !configured[endpoint] {
			return work.Digest{}, ErrFrame
		}
	}
	return digest, nil
}

// IsServingResourceObservation requires the connector's stable Service proof.
func IsServingResourceObservation(report *Observation) bool {
	if len(report.GetResources()) != 1 {
		return false
	}
	item := report.GetResources()[0]
	return item.GetReady() && slices.Contains(item.GetConditions(), agentv1.ResourceCondition_RESOURCE_CONDITION_SERVING) &&
		!slices.Contains(item.GetConditions(), agentv1.ResourceCondition_RESOURCE_CONDITION_ISOLATION_DEGRADED)
}
