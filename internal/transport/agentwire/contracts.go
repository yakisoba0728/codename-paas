package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

type (
	ProtocolProblem    = workcodec.ProtocolProblem
	Hello              = workcodec.Hello
	HelloResult        = workcodec.HelloResult
	JournalProof       = workcodec.JournalProof
	SessionLease       = workcodec.SessionLease
	Heartbeat          = workcodec.Heartbeat
	Receipt            = workcodec.Receipt
	ReceiptAck         = workcodec.ReceiptAck
	Observation        = workcodec.Observation
	AgentRole          = agentv1.AgentRole
	ReportProof        = workcodec.ReportProof
	SignedEnvelope     = workcodec.SignedEnvelope
	CertificateRenewal = workcodec.CertificateRenewal
	CertificateResult  = workcodec.CertificateResult
	Message            = workcodec.Message
	Compatibility      = workcodec.Compatibility
	ActionRequirement  = workcodec.ActionRequirement
	ObservationMode    = workcodec.ObservationMode
)

const (
	ClusterTarget    = agentv1.TargetKind_TARGET_KIND_CLUSTER
	ClusterConnector = agentv1.AgentRole_AGENT_ROLE_CLUSTER_CONNECTOR
	Normal           = workcodec.Normal
	Diverged         = workcodec.Diverged
	ObserveOnly      = workcodec.ObserveOnly
)

func Encode(m Message) ([]byte, error)    { return workcodec.Canonical(m) }
func Decode(data []byte, m Message) error { return workcodec.Decode(data, m) }

func EnvelopeAction(w *SignedEnvelope) (work.ActionKind, error) {
	return workcodec.InputAction(w.Input)
}

func AllowsRestartInput(w *SignedEnvelope, capabilities []string) bool {
	return workcodec.AllowsRestartInput(w, capabilities)
}
