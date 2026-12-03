package work

import (
	"crypto/sha256"
)

// SessionChallenge derives the public challenge from a freshly generated, signer-owned session ID.
func SessionChallenge(session ID) Digest {
	return sha256.Sum256(append([]byte("codename/agent-session-challenge/v1\x00"), session[:]...))
}
