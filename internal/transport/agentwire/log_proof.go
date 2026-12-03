package agentwire

import (
	"crypto/ed25519"
	"crypto/subtle"
	"time"

	"github.com/codename-dev/codename/internal/workcodec"
)

func VerifyLogSignature(frame Message, key ed25519.PublicKey, agent, session, keyID string, challenge []byte) error {
	var proof *workcodec.ReportProof
	switch message := frame.(type) {
	case *LogBatch:
		proof = message.ReportProof
	case *LogGap:
		proof = message.ReportProof
	}
	if proof == nil || proof.AgentId != agent || proof.SessionId != session || proof.KeyId != keyID ||
		proof.ReportSequence == 0 || len(key) != ed25519.PublicKeySize ||
		len(challenge) != 32 || subtle.ConstantTimeCompare(proof.SessionChallenge, challenge) != 1 {
		return ErrFrame
	}
	input, err := workcodec.SigningInput(frame)
	if err != nil || !ed25519.Verify(key, input, proof.Signature) {
		return ErrFrame
	}
	return nil
}

func SetLogProof(frame Message, proof *workcodec.ReportProof) error {
	switch message := frame.(type) {
	case *LogBatch:
		message.ReportProof = proof
	case *LogGap:
		message.ReportProof = proof
	default:
		return ErrFrame
	}
	return nil
}

func VerifyLogGrantSignature(grant *DataStreamGrant, key ed25519.PublicKey) error {
	if grant == nil || len(key) != ed25519.PublicKeySize {
		return ErrFrame
	}
	input, err := workcodec.SigningInput(grant)
	if err != nil || !ed25519.Verify(key, input, grant.Grant) {
		return ErrFrame
	}
	return nil
}

func SignLogGrant(grant *DataStreamGrant, issuedAt, expiresAt time.Time, sign func([]byte) ([]byte, error)) ([]byte, error) {
	grant.IssuedAt = workcodec.Timestamp(issuedAt)
	grant.ExpiresAt = workcodec.Timestamp(expiresAt)
	input, err := workcodec.SigningInput(grant)
	if err != nil {
		return nil, err
	}
	grant.Grant, err = sign(input)
	if err != nil {
		return nil, err
	}
	return Encode(grant)
}
