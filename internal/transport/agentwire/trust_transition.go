package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func EncodeTrustTransition(installation work.ID, previous, next work.Generation, manifest work.Digest, keyID string, sign func([]byte) ([]byte, error)) ([]byte, error) {
	transition := &agentv1.TrustTransition{InstallationId: installation.String(), PreviousGeneration: uint64(previous),
		TrustGeneration: uint64(next), TrustManifestDigest: manifest[:], KeyId: keyID}
	body, err := workcodec.SigningInput(transition)
	if err != nil {
		return nil, err
	}
	transition.Signature, err = sign(body)
	if err != nil {
		return nil, err
	}
	return workcodec.Canonical(transition)
}
