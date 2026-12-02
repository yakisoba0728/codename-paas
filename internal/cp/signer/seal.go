package signer

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

type Challenge struct {
	PreviousSealingKeyID                           work.Digest
	ID                                             work.ID
	Mode                                           agentv1.SealingBindingMode
	Scope                                          trust.EnrollmentScope
	EnrollmentID, AgentID                          work.ID
	EnrollmentGeneration                           work.Generation
	IdentityKey                                    [32]byte
	TokenDigest, CSRDigest, CertificateFingerprint work.Digest
	Nonce                                          [32]byte
	ExpiresAt                                      time.Time
	Consumed                                       bool
}

type SealProof struct {
	PublicKey                     [32]byte
	KeyID                         work.Digest
	Possession, IdentitySignature []byte
}

func mac256(key, message []byte) work.Digest {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(message)
	return work.Digest(mac.Sum(nil))
}

func (r *Registry) ephemeral(challenge Challenge) (*ecdh.PrivateKey, error) {
	mac := hmac.New(sha256.New, r.challengeKey[:])
	_, _ = mac.Write(challenge.ID[:])
	_, _ = mac.Write(challenge.Nonce[:])
	scalar := mac.Sum(nil)
	defer clear(scalar)
	return ecdh.X25519().NewPrivateKey(scalar)
}

func (r *Registry) beginSeal(ctx context.Context, tx RegistrationTx, challenge Challenge, bound time.Time) (*agentv1.SealingKeyChallenge, error) {
	id, err := r.ids.New()
	if err != nil {
		return nil, err
	}
	if id == (work.ID{}) {
		return nil, trust.ErrDenied
	}
	challenge.ID = id
	challenge.ExpiresAt = r.clock.Now().Add(trust.ChallengeLifetime)
	if !bound.IsZero() && bound.Before(challenge.ExpiresAt) {
		challenge.ExpiresAt = bound
	}
	if _, err := rand.Read(challenge.Nonce[:]); err != nil {
		return nil, err
	}
	key, err := r.ephemeral(challenge)
	if err != nil {
		return nil, err
	}
	if err := tx.PutChallenge(ctx, challenge); err != nil {
		return nil, err
	}
	return challengeMessage(id, challenge.Nonce, challenge.ExpiresAt, key.PublicKey().Bytes()), nil
}

func (c Challenge) matches(expected Challenge) bool {
	return c.Scope.Matches(expected.Scope) && c.Mode == expected.Mode &&
		c.EnrollmentID == expected.EnrollmentID && c.AgentID == expected.AgentID &&
		c.EnrollmentGeneration == expected.EnrollmentGeneration && c.IdentityKey == expected.IdentityKey &&
		c.TokenDigest == expected.TokenDigest && c.CSRDigest == expected.CSRDigest &&
		c.CertificateFingerprint == expected.CertificateFingerprint && c.PreviousSealingKeyID == expected.PreviousSealingKeyID
}

func (r *Registry) verifySeal(ctx context.Context, tx RegistrationTx, expected Challenge, id work.ID, proof SealProof, now time.Time) (trust.Seal, error) {
	if id == (work.ID{}) || len(proof.Possession) != sha256.Size || len(proof.IdentitySignature) != ed25519.SignatureSize ||
		proof.KeyID != sha256.Sum256(proof.PublicKey[:]) {
		return trust.Seal{}, trust.ErrDenied
	}
	challenge, err := tx.Challenge(ctx, id)
	if err != nil {
		return trust.Seal{}, err
	}
	if challenge.ID != id || challenge.Consumed || !now.Before(challenge.ExpiresAt) || !challenge.matches(expected) {
		return trust.Seal{}, trust.ErrDenied
	}
	key, err := r.ephemeral(challenge)
	if err != nil {
		return trust.Seal{}, err
	}
	body, err := workcodec.SigningInput(sealingBinding(challenge, key.PublicKey().Bytes(), proof))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(expected.IdentityKey[:]), body, proof.IdentitySignature) {
		return trust.Seal{}, trust.ErrDenied
	}
	public, err := ecdh.X25519().NewPublicKey(proof.PublicKey[:])
	if err != nil {
		return trust.Seal{}, trust.ErrDenied
	}
	shared, err := key.ECDH(public)
	if err != nil {
		return trust.Seal{}, trust.ErrDenied
	}
	defer clear(shared)
	hmacKey, err := hkdf.Key(sha256.New, shared, challenge.Nonce[:], "codename.agent.v1/sealing-key-pop/1", sha256.Size)
	if err != nil {
		return trust.Seal{}, err
	}
	defer clear(hmacKey)
	digest := sha256.Sum256(body)
	expectedMAC := mac256(hmacKey, digest[:])
	if !hmac.Equal(expectedMAC[:], proof.Possession) {
		return trust.Seal{}, trust.ErrDenied
	}
	return trust.Seal{ID: proof.KeyID, PublicKey: proof.PublicKey}, nil
}

func sealingBinding(challenge Challenge, ephemeral []byte, proof SealProof) *agentv1.SealingKeyBinding {
	identityDigest := sha256.Sum256(challenge.IdentityKey[:])
	binding := &agentv1.SealingKeyBinding{
		Mode: challenge.Mode, InstallationId: challenge.Scope.InstallationID.String(),
		OrgId: challenge.Scope.OrganizationID.String(), TargetId: challenge.Scope.TargetID.String(),
		TrustGeneration: uint64(challenge.Scope.TrustGeneration), IdentityPublicKeyDigest: identityDigest[:],
		DeliveryPublicKey: proof.PublicKey[:], DeliveryKeyId: proof.KeyID[:], Purpose: "secret-delivery",
		Challenge: challengeMessage(challenge.ID, challenge.Nonce, challenge.ExpiresAt, ephemeral),
	}
	if challenge.Mode == agentv1.SealingBindingMode_SEALING_BINDING_MODE_ENROLL {
		binding.EnrollmentTokenDigest = challenge.TokenDigest[:]
	} else {
		binding.AgentId = challenge.AgentID.String()
		binding.EnrollmentGeneration = uint64(challenge.EnrollmentGeneration)
	}
	return binding
}
