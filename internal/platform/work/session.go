package work

import (
	"crypto/sha256"
)

// SessionChallenge derives the public challenge from a freshly generated, signer-owned session ID.
func SessionChallenge(session ID) Digest {
	return sha256.Sum256(append([]byte("codename/agent-session-challenge/v1\x00"), session[:]...))
}

// ConnectorCandidateWatermark scopes readiness for a specific revision to its
// Service without advancing the Service's stable-selector evidence.
func ConnectorCandidateWatermark(service, revision ID) ID {
	var input [2 * len(ID{})]byte
	copy(input[:], service[:])
	copy(input[len(service):], revision[:])
	sum := sha256.Sum256(append([]byte("codename/connector-candidate-watermark/v1\x00"), input[:]...))
	return ID(sum[:len(service)])
}
