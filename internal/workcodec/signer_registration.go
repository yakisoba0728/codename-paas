package workcodec

import (
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type EnrollmentPollProof struct {
	EnrollmentID work.ID
	Challenge    work.Digest
	Evidence     SignatureEvidence
}

func DecodeEnrollmentPoll(raw []byte) (EnrollmentPollProof, error) {
	message := new(agentv1.EnrollmentPoll)
	if err := decodeInto(raw, message); err != nil {
		return EnrollmentPollProof{}, err
	}
	id := signerID(message.EnrollmentId)
	challenge, ok := signerDigest(message.Challenge)
	if !ok || id == (work.ID{}) {
		return EnrollmentPollProof{}, ErrNonCanonical
	}
	evidence, err := newSignatureEvidence(message, message.Proof)
	if err != nil {
		return EnrollmentPollProof{}, err
	}
	return EnrollmentPollProof{EnrollmentID: id, Challenge: challenge, Evidence: evidence}, nil
}

type SealMode uint8

const (
	SealEnroll SealMode = iota + 1
	SealReturn
	SealRotate
)

type SealChallenge struct {
	ID                        work.ID
	Nonce, EphemeralPublicKey [32]byte
	ExpiresAt                 time.Time
}

type SealBinding struct {
	Mode                                              SealMode
	InstallationID, OrganizationID, TargetID, AgentID work.ID
	EnrollmentGeneration, TrustGeneration             work.Generation
	TokenDigest, IdentityKeyDigest, DeliveryKeyID     work.Digest
	DeliveryPublicKey                                 [32]byte
	Challenge                                         SealChallenge
}

func SealBindingSigningInput(b SealBinding) ([]byte, error) {
	c := b.Challenge
	message := &agentv1.SealingKeyBinding{
		InstallationId: b.InstallationID.String(), OrgId: b.OrganizationID.String(),
		TargetId: b.TargetID.String(), TrustGeneration: uint64(b.TrustGeneration),
		IdentityPublicKeyDigest: b.IdentityKeyDigest[:], DeliveryKeyId: b.DeliveryKeyID[:],
		DeliveryPublicKey: b.DeliveryPublicKey[:], Purpose: "secret-delivery",
		Challenge: &agentv1.SealingKeyChallenge{
			ChallengeId: c.ID.String(), Nonce: c.Nonce[:], ExpiresAt: timestamppb.New(c.ExpiresAt),
			EphemeralPublicKey: c.EphemeralPublicKey[:],
		},
	}
	switch b.Mode {
	case SealEnroll:
		message.Mode = agentv1.SealingBindingMode_SEALING_BINDING_MODE_ENROLL
		message.EnrollmentTokenDigest = b.TokenDigest[:]
	case SealReturn, SealRotate:
		message.Mode = agentv1.SealingBindingMode_SEALING_BINDING_MODE_RETURN
		if b.Mode == SealRotate {
			message.Mode = agentv1.SealingBindingMode_SEALING_BINDING_MODE_ROTATE
		}
		message.AgentId = b.AgentID.String()
		message.EnrollmentGeneration = uint64(b.EnrollmentGeneration)
	default:
		return nil, ErrNonCanonical
	}
	return SigningInput(message)
}
