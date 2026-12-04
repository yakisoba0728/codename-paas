package workcodec

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const domain = "codename.agent.v1/"

type signingProjection struct {
	purpose string
	clear   []string
}

// Each signature excludes only itself. Other proofs remain bound to the message.
var signingProjections = map[protoreflect.FullName]signingProjection{
	"codename.agent.v1.SignedEnvelope":     {"work-envelope", []string{"signature", "input"}},
	"codename.agent.v1.HelloResult":        {"hello-checkpoint", []string{"checkpoint_proof.signature"}},
	"codename.agent.v1.SessionLease":       {"session-lease", []string{"signature"}},
	"codename.agent.v1.DataStreamGrant":    {"data-stream-grant", []string{"grant"}},
	"codename.agent.v1.ReceiptAck":         {"receipt-ack", []string{"signature"}},
	"codename.agent.v1.SealingKeyBinding":  {"sealing-key-binding", nil},
	"codename.agent.v1.TrustTransition":    {"trust-transition", []string{"signature"}},
	"codename.agent.v1.CertificateRenewal": {"certificate-renewal", []string{"report_proof.signature"}},
	"codename.agent.v1.EnrollmentPoll":     {"enrollment-poll", []string{"proof"}},
	"codename.agent.v1.WorkReceipt":        {"work-receipt", []string{"report_proof.signature"}},
	"codename.agent.v1.Observation":        {"observation", []string{"report_proof.signature"}},
	"codename.agent.v1.JournalProof":       {"journal-proof", []string{"report_proof.signature"}},
	"codename.agent.v1.Heartbeat":          {"heartbeat", []string{"report_proof.signature"}},
	"codename.agent.v1.LogBatch":           {"log-batch", []string{"report_proof.signature"}},
	"codename.agent.v1.LogGap":             {"log-gap", []string{"report_proof.signature"}},
	"codename.agent.v1.ScheduleLease":      {"schedule-lease", []string{"signature"}},
}

func SigningInput(message proto.Message) ([]byte, error) {
	if message == nil || !message.ProtoReflect().IsValid() {
		return nil, ErrNonCanonical
	}
	projection, ok := signingProjections[message.ProtoReflect().Descriptor().FullName()]
	if !ok {
		return nil, ErrNonCanonical
	}
	projected := proto.Clone(message).ProtoReflect()
	for _, path := range projection.clear {
		clearPath(projected, path)
	}
	return preimage(projection.purpose, projected.Interface())
}

// RenewalLeasePrepareInput signs a receipt challenge that grants no work authority.
func RenewalLeasePrepareInput(lease *SessionLease) ([]byte, error) {
	if lease == nil {
		return nil, ErrNonCanonical
	}
	projected := proto.CloneOf(lease)
	projected.Signature = nil
	return preimage("renewal-lease-prepare", projected)
}

func clearPath(message protoreflect.Message, path string) {
	name, rest, nested := strings.Cut(path, ".")
	field := message.Descriptor().Fields().ByName(protoreflect.Name(name))
	if !nested {
		message.Clear(field)
	} else if message.Has(field) {
		clearPath(message.Get(field).Message(), rest)
	}
}

func preimage(purpose string, message proto.Message) ([]byte, error) {
	return appendMessage([]byte(domain+purpose+"/1\x00"), message.ProtoReflect())
}

func InputDigest(input *agentv1.WorkInput) (work.Digest, error) {
	body, err := Canonical(input)
	if err != nil {
		return work.Digest{}, err
	}
	return sha256.Sum256(body), nil
}

// WorkKeyInput binds a logical effect across retries, including a fresh seal for that same effect.
func WorkKeyInput(envelope *agentv1.SignedEnvelope) ([]byte, error) {
	if envelope == nil || envelope.Input == nil || len(envelope.ProtoReflect().GetUnknown()) != 0 {
		return nil, ErrNonCanonical
	}
	action, err := InputAction(envelope.Input)
	declared, declaredErr := actionKind(envelope.Action)
	if err != nil || declaredErr != nil || action != declared {
		return nil, errors.New("envelope action does not match work input")
	}
	input := envelope.Input
	if input.GetDeliverSecret() != nil {
		input = proto.CloneOf(input)
		delivery := input.GetDeliverSecret()
		delivery.SealedValue, delivery.DeliveryKeyId = nil, nil
	}
	if input.GetEnsureTunnelConnector() != nil {
		input = proto.CloneOf(input)
		connector := input.GetEnsureTunnelConnector()
		connector.SealedValue, connector.DeliveryKeyId = nil, nil
	}
	digest, err := InputDigest(input)
	if err != nil {
		return nil, err
	}
	// Envelope fields 1-10, 14, 15 and 27-29, with the digest of the unsealed input.
	projected := &agentv1.SignedEnvelope{
		InstallationId: envelope.InstallationId, OrgId: envelope.OrgId, ProjectId: envelope.ProjectId,
		EnvironmentId: envelope.EnvironmentId, AgentId: envelope.AgentId, TargetKind: envelope.TargetKind,
		TargetId: envelope.TargetId, Role: envelope.Role, Action: envelope.Action, InputDigest: digest[:],
		OperationId: envelope.OperationId, Step: envelope.Step,
		ResourceGeneration: envelope.ResourceGeneration, Scope: envelope.Scope, ResourceId: envelope.ResourceId,
	}
	return preimage("work-key", projected)
}

func WorkDigest(envelope *agentv1.SignedEnvelope) (work.Digest, error) {
	body, err := WorkKeyInput(envelope)
	if err != nil {
		return work.Digest{}, err
	}
	return sha256.Sum256(body), nil
}

// CheckEnvelopeDigests checks content binding before the caller verifies authority, generations and expiry.
func CheckEnvelopeDigests(envelope *agentv1.SignedEnvelope) error {
	if envelope == nil || envelope.SigningFormat != 1 || !validScope(envelope) {
		return errors.New("invalid envelope scope or signing format")
	}
	actualInput, err := InputDigest(envelope.Input)
	if err != nil {
		return err
	}
	actualWork, err := WorkDigest(envelope)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(actualInput[:], envelope.InputDigest) != 1 ||
		subtle.ConstantTimeCompare(actualWork[:], envelope.WorkDigest) != 1 {
		return errors.New("envelope digest mismatch")
	}
	return nil
}

func validScope(envelope *agentv1.SignedEnvelope) bool {
	if envelope.InstallationId == "" || envelope.OrgId == "" || envelope.AgentId == "" ||
		envelope.TargetId == "" || envelope.OperationId == "" || envelope.ResourceId == "" ||
		envelope.TargetKind == 0 || envelope.Role == 0 {
		return false
	}
	switch envelope.Scope {
	case agentv1.WorkScope_WORK_SCOPE_UNSPECIFIED:
		return false
	case agentv1.WorkScope_WORK_SCOPE_INSTALLATION, agentv1.WorkScope_WORK_SCOPE_ORGANIZATION:
		return envelope.ProjectId == "" && envelope.EnvironmentId == ""
	case agentv1.WorkScope_WORK_SCOPE_PROJECT:
		return envelope.ProjectId != "" && envelope.EnvironmentId == ""
	case agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT:
		return envelope.ProjectId != "" && envelope.EnvironmentId != ""
	default:
		return false
	}
}
