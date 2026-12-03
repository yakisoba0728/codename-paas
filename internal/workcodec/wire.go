package workcodec

import (
	"crypto/sha256"
	"errors"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type (
	ProtocolProblem   = agentv1.ProtocolProblem
	Message           = proto.Message
	Hello             = agentv1.Hello
	HelloResult       = agentv1.HelloResult
	CheckpointProof   = agentv1.CheckpointProof
	JournalProof      = agentv1.JournalProof
	HistoryRegression = agentv1.HistoryRegression
	ReportProof       = agentv1.ReportProof
	SessionLease      = agentv1.SessionLease
	SignedEnvelope    = agentv1.SignedEnvelope

	Receipt              = agentv1.WorkReceipt
	ReceiptAck           = agentv1.ReceiptAck
	Watermark            = agentv1.ResourceWatermark
	Heartbeat            = agentv1.Heartbeat
	ObservationWatermark = agentv1.ObservationWatermark
	Observation          = agentv1.Observation
	CertificateRenewal   = agentv1.CertificateRenewal
	CertificateResult    = agentv1.CertificateResult
	TargetKind           = agentv1.TargetKind
	AgentRole            = agentv1.AgentRole
	ObservationMode      = agentv1.ObservationMode
)

const (
	EnvironmentWorkScope       = agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT
	EdgeRole                   = agentv1.AgentRole_AGENT_ROLE_EDGE
	EdgeProfile                = agentv1.RouteProfile_ROUTE_PROFILE_EDGE
	TunnelProfile              = agentv1.RouteProfile_ROUTE_PROFILE_TUNNEL
	HTTPProbe                  = agentv1.ProbeKind_PROBE_KIND_HTTP
	ClusterTarget              = agentv1.TargetKind_TARGET_KIND_CLUSTER
	ClusterConnector           = agentv1.AgentRole_AGENT_ROLE_CLUSTER_CONNECTOR
	KubernetesStageUnspecified = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_UNSPECIFIED
	KubernetesPrepare          = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_PREPARE
	KubernetesShift            = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_SHIFT
	KubernetesRestart          = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_RESTART
	UnspecifiedReceipt         = agentv1.ReceiptPhase_RECEIPT_PHASE_UNSPECIFIED
	UnspecifiedMode            = agentv1.ObservationMode_OBSERVATION_MODE_UNSPECIFIED
	Normal                     = agentv1.ObservationMode_OBSERVATION_MODE_NORMAL
	ObserveOnly                = agentv1.ObservationMode_OBSERVATION_MODE_OBSERVE_ONLY
	Diverged                   = agentv1.ObservationMode_OBSERVATION_MODE_DIVERGED
	Accepted                   = agentv1.ReceiptPhase_RECEIPT_PHASE_ACCEPTED
	Completed                  = agentv1.ReceiptPhase_RECEIPT_PHASE_COMPLETED
	Rejected                   = agentv1.ReceiptPhase_RECEIPT_PHASE_REJECTED
	ResultUnknown              = agentv1.ReceiptPhase_RECEIPT_PHASE_RESULT_UNKNOWN
	ResultUnknownCode          = string(errcode.WORK002)
	ObservationWatermarkLimit  = 4096
)

func ValidResultUnknown(r *Receipt) bool {
	// Older agents wrote the operation hold reason into the signed code.
	return r.GetReceiptPhase() == ResultUnknown && r.GetObservedGeneration() == 0 &&
		(r.GetCode() == ResultUnknownCode || r.GetCode() == "result-unknown")
}

func Clone[M Message](m M) M  { return proto.CloneOf(m) }
func Equal(a, b Message) bool { return proto.Equal(a, b) }

func SetReceiptProof(receipt *Receipt, proof *ReportProof) {
	proof.JournalCounter = receipt.ReportProof.JournalCounter
	proof.ReportSequence = receipt.ReportProof.ReportSequence
	receipt.ReportProof = proof
}

// ReceiptDigest survives retransmission with a new session and challenge.
func ReceiptDigest(receipt *Receipt) ([32]byte, error) {
	stable := Clone(receipt)
	p := stable.ReportProof
	if p == nil {
		return [32]byte{}, ErrNonCanonical
	}
	p.SessionId, p.SessionChallenge, p.Signature = "", nil, nil
	data, err := Canonical(stable)
	return sha256.Sum256(data), err
}

func RegressionFromAck(ack *ReceiptAck) *HistoryRegression {
	return &HistoryRegression{
		LastReceiptSequence: ack.CommittedReportSequence, ResourceWatermarks: ack.ResourceWatermarks,
		CommittedEvidence: &agentv1.HistoryRegression_PreviousAck{PreviousAck: ack},
	}
}

func RegressionFromCheckpoint(checkpoint *HelloResult) *HistoryRegression {
	return &HistoryRegression{
		LastReceiptSequence: checkpoint.LastReceiptSequence, ResourceWatermarks: checkpoint.ResourceWatermarks,
		CommittedEvidence: &agentv1.HistoryRegression_PreviousCheckpoint{PreviousCheckpoint: checkpoint},
	}
}

func RegressionFromEnvelope(envelope *SignedEnvelope) *HistoryRegression {
	header := Clone(envelope)
	header.Input = nil
	return &HistoryRegression{
		ResourceWatermarks: []*Watermark{{ResourceId: envelope.ResourceId, MaxGeneration: envelope.ResourceGeneration}},
		CommittedEvidence:  &agentv1.HistoryRegression_PreviousEnvelope{PreviousEnvelope: header},
	}
}

type JournalHead struct {
	Instance         string
	Counter          uint64
	Digest, Previous []byte
}

func Timestamp(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }

var (
	ErrWorkFenced      = errors.New("stale or conflicting work")
	ErrJournalDiverged = errors.New("journal diverged")
	ErrWorkDenied      = errors.New("work is not authorized")
)

func DecodeEnvelopeInput(data []byte) (*agentv1.WorkInput, error) {
	input := new(agentv1.WorkInput)
	return input, Decode(data, input)
}
