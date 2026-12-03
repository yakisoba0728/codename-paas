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
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

type Challenge struct {
	PreviousSealingKeyID                           work.Digest
	ID                                             work.ID
	Mode                                           workcodec.SealMode
	Scope                                          trust.EnrollmentScope
	EnrollmentID, AgentID                          work.ID
	EnrollmentGeneration                           work.Generation
	IdentityKey                                    [32]byte
	TokenDigest, CSRDigest, CertificateFingerprint work.Digest
	Nonce                                          [32]byte
	ExpiresAt                                      time.Time
	Consumed                                       bool
	RotationSlot                                   work.ID
	RotationMFA                                    ports.ChallengeID
	Replacement                                    ReplacementResult
}

type ReplacementResult struct {
	ChallengeID    work.ID
	KeyID          work.Digest
	ReturnApproval ports.EnrollmentRef
	CSRDigest      work.Digest
	Certificate    ports.Certificate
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

func (r *Registry) beginSeal(ctx context.Context, tx RegistrationTx, challenge Challenge, bound time.Time) (workcodec.SealChallenge, error) {
	id, err := r.ids.New()
	if err != nil {
		return workcodec.SealChallenge{}, err
	}
	if id == (work.ID{}) {
		return workcodec.SealChallenge{}, trust.ErrDenied
	}
	challenge.ID = id
	challenge.ExpiresAt = r.clock.Now().Add(trust.ChallengeLifetime)
	if !bound.IsZero() && bound.Before(challenge.ExpiresAt) {
		challenge.ExpiresAt = bound
	}
	if _, err := rand.Read(challenge.Nonce[:]); err != nil {
		return workcodec.SealChallenge{}, err
	}
	key, err := r.ephemeral(challenge)
	if err != nil {
		return workcodec.SealChallenge{}, err
	}
	if err := tx.PutChallenge(ctx, challenge); err != nil {
		return workcodec.SealChallenge{}, err
	}
	return sealChallenge(challenge, key.PublicKey()), nil
}

func (c Challenge) matches(expected Challenge) bool {
	return c.Scope.Matches(expected.Scope) && c.Mode == expected.Mode &&
		c.EnrollmentID == expected.EnrollmentID && c.AgentID == expected.AgentID &&
		c.EnrollmentGeneration == expected.EnrollmentGeneration && c.IdentityKey == expected.IdentityKey &&
		c.TokenDigest == expected.TokenDigest && c.CSRDigest == expected.CSRDigest &&
		c.CertificateFingerprint == expected.CertificateFingerprint && c.PreviousSealingKeyID == expected.PreviousSealingKeyID
}

func (c Challenge) isCurrentReplacement(node trust.Identity, mode workcodec.SealMode, key work.Digest) bool {
	return c.Consumed && !node.Current.Revoked && c.Replacement.ChallengeID == c.ID && c.Replacement.KeyID == key && node.SealingKeyID == key &&
		c.Mode == mode && c.Scope.Matches(existingChallenge(node, mode).Scope) &&
		c.AgentID == node.AgentID && c.IdentityKey == node.PublicKey
}

func (r *Registry) verifySeal(ctx context.Context, tx RegistrationTx, expected Challenge, id work.ID, proof SealProof, now time.Time) (trust.Seal, error) {
	challenge, err := readChallenge(ctx, tx, id)
	if err != nil {
		return trust.Seal{}, err
	}
	return r.verifyLiveSeal(challenge, expected, proof, now)
}

func (r *Registry) verifyLiveSeal(challenge, expected Challenge, proof SealProof, now time.Time) (trust.Seal, error) {
	if challenge.Consumed || !now.Before(challenge.ExpiresAt) || !challenge.matches(expected) {
		return trust.Seal{}, trust.ErrDenied
	}
	return r.verifySealProof(challenge, proof)
}

func readChallenge(ctx context.Context, tx RegistrationTx, id work.ID) (Challenge, error) {
	if id == (work.ID{}) {
		return Challenge{}, trust.ErrDenied
	}
	challenge, err := tx.Challenge(ctx, id)
	if err != nil {
		return Challenge{}, err
	}
	if challenge.ID != id {
		return Challenge{}, trust.ErrDenied
	}
	return challenge, nil
}

func (r *Registry) verifySealProof(challenge Challenge, proof SealProof) (trust.Seal, error) {
	if len(proof.Possession) != sha256.Size || len(proof.IdentitySignature) != ed25519.SignatureSize ||
		proof.KeyID != sha256.Sum256(proof.PublicKey[:]) {
		return trust.Seal{}, trust.ErrDenied
	}
	key, err := r.ephemeral(challenge)
	if err != nil {
		return trust.Seal{}, err
	}
	body, err := workcodec.SealBindingSigningInput(sealingBinding(challenge, key.PublicKey(), proof))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(challenge.IdentityKey[:]), body, proof.IdentitySignature) {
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

func sealChallenge(challenge Challenge, ephemeral *ecdh.PublicKey) workcodec.SealChallenge {
	return workcodec.SealChallenge{
		ID: challenge.ID, Nonce: challenge.Nonce, ExpiresAt: challenge.ExpiresAt,
		EphemeralPublicKey: [32]byte(ephemeral.Bytes()),
	}
}

func sealingBinding(challenge Challenge, ephemeral *ecdh.PublicKey, proof SealProof) workcodec.SealBinding {
	return workcodec.SealBinding{
		Mode: challenge.Mode, InstallationID: challenge.Scope.InstallationID,
		OrganizationID: challenge.Scope.OrganizationID, TargetID: challenge.Scope.TargetID,
		AgentID: challenge.AgentID, EnrollmentGeneration: challenge.EnrollmentGeneration,
		TrustGeneration: challenge.Scope.TrustGeneration, TokenDigest: challenge.TokenDigest,
		IdentityKeyDigest: sha256.Sum256(challenge.IdentityKey[:]), DeliveryPublicKey: proof.PublicKey,
		DeliveryKeyID: proof.KeyID, Challenge: sealChallenge(challenge, ephemeral),
	}
}
