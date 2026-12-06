package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

type (
	TrustTransition      = agentv1.TrustTransition
	ProtocolProblem      = workcodec.ProtocolProblem
	Hello                = workcodec.Hello
	HelloResult          = workcodec.HelloResult
	JournalProof         = workcodec.JournalProof
	SessionLease         = workcodec.SessionLease
	Heartbeat            = workcodec.Heartbeat
	ObservationWatermark = workcodec.ObservationWatermark
	Receipt              = workcodec.Receipt
	ReceiptAck           = workcodec.ReceiptAck
	Observation          = workcodec.Observation
	SignedEnvelope       = workcodec.SignedEnvelope
	CertificateRenewal   = workcodec.CertificateRenewal
	CertificateResult    = workcodec.CertificateResult
	Message              = workcodec.Message
	Compatibility        = workcodec.Compatibility
	ActionRequirement    = workcodec.ActionRequirement
	ObservationMode      = workcodec.ObservationMode
)

const (
	ClusterTarget             = workcodec.ClusterTarget
	ClusterConnector          = workcodec.ClusterConnector
	UnspecifiedMode           = workcodec.UnspecifiedMode
	Normal                    = workcodec.Normal
	Diverged                  = workcodec.Diverged
	ObserveOnly               = workcodec.ObserveOnly
	ObservationWatermarkLimit = workcodec.ObservationWatermarkLimit
)

func Encode(m Message) ([]byte, error)    { return workcodec.Canonical(m) }
func Decode(data []byte, m Message) error { return workcodec.Decode(data, m) }

func EnvelopeAction(w *SignedEnvelope) (work.ActionKind, error) {
	return workcodec.InputAction(w.Input)
}

type (
	CheckpointProof = workcodec.CheckpointProof
	ReportProof     = workcodec.ReportProof
	Watermark       = workcodec.Watermark
	AgentRole       = workcodec.AgentRole
	CommittedFloor  = workcodec.CommittedFloor
)

const (
	ServerTarget       = workcodec.ServerTarget
	WorkloadRole       = workcodec.WorkloadRole
	BuilderRole        = workcodec.BuilderRole
	Accepted           = workcodec.Accepted
	Completed          = workcodec.Completed
	Rejected           = workcodec.Rejected
	ResultUnknown      = workcodec.ResultUnknown
	ResultUnknownCode  = workcodec.ResultUnknownCode
	UnspecifiedReceipt = workcodec.UnspecifiedReceipt
)

var DockerCompatibility = workcodec.DockerCompatibility
var DockerActions = workcodec.DockerActions
var Timestamp = workcodec.Timestamp
var SigningInput = workcodec.SigningInput

func RenewalLeasePrepareInput(lease *SessionLease) ([]byte, error) {
	return workcodec.RenewalLeasePrepareInput(lease)
}

var ReceiptDigest = workcodec.ReceiptDigest
var ValidResultUnknown = workcodec.ValidResultUnknown
var DecodeJournalReport = workcodec.DecodeJournalReport
var DecodeHelloCheckpoint = workcodec.DecodeHelloCheckpoint
var DecodeCommittedReceipt = workcodec.DecodeCommittedReceipt
var DecodeCommittedObservation = workcodec.DecodeCommittedObservation

type DockerRevisionInput = workcodec.DockerRevisionInput
type DockerRetirementInput = workcodec.DockerRetirementInput
type WorkInput = workcodec.WorkInput
type SignerEnvelope = workcodec.SignerEnvelope
type SignerInput = workcodec.SignerInput
type WorkAttempt = workcodec.WorkAttempt
type WorkAuthorization = workcodec.WorkAuthorization

const EnvironmentScope = work.ScopeEnvironment

var PrepareDockerRevision = workcodec.PrepareDockerRevision
var PrepareDockerRetirement = workcodec.PrepareDockerRetirement
var PrepareSignerEnvelope = workcodec.PrepareSignerEnvelope

func AllowsRestartInput(w *SignedEnvelope, capabilities []string) bool {
	return workcodec.AllowsRestartInput(w, capabilities)
}

var DecodeEnvelopeInput = workcodec.DecodeEnvelopeInput
var DecodeSignerInput = workcodec.DecodeSignerInput

type RunBuildInput = workcodec.RunBuildInput

var EncodeRunBuild = workcodec.EncodeRunBuild
var RecordVerifiedBuild = workcodec.RecordVerifiedBuild

type BuildDeliveryInput = workcodec.BuildDeliveryInput

func EncodeBuildDelivery(input BuildDeliveryInput) ([]byte, error) {
	return workcodec.EncodeBuildDelivery(input)
}

const RegistryPullPurpose = workcodec.RegistryPullPurpose

func PullImageDigest(repository string, digest work.Digest, version work.ID) (work.Digest, error) {
	return workcodec.PullImageDigest(repository, digest, version)
}

func EncodeImagePullDelivery(ensure work.StepNumber, image work.Digest, input BuildDeliveryInput) ([]byte, error) {
	return workcodec.EncodeImagePullDelivery(ensure, image, input)
}

func EncodeDockerSecretDelivery(target work.ID, ref work.RuntimeSecret, input BuildDeliveryInput) ([]byte, error) {
	return workcodec.EncodeDockerSecretDelivery(target, ref, input)
}

func BuildDeliveryBinding(key work.WorkKey, agent work.ID, generation work.Generation,
	keyID work.Digest, secret, version work.ID, purpose string) ([]byte, error) {
	return workcodec.BuildDeliveryBinding(key, agent, generation, keyID, secret, version, purpose)
}
