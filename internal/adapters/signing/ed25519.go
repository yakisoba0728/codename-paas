package signing

import (
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
)

var errInvalidKey = errors.New("invalid Ed25519 signing key")

type Ed25519 struct {
	key ed25519.PrivateKey
}

func NewEd25519(seed []byte) (*Ed25519, error) {
	if len(seed) != ed25519.SeedSize || subtle.ConstantTimeCompare(seed, make([]byte, ed25519.SeedSize)) == 1 {
		return nil, errInvalidKey
	}
	return &Ed25519{key: ed25519.NewKeyFromSeed(seed)}, nil
}

func (k *Ed25519) PublicKey() [32]byte {
	return [32]byte(k.key.Public().(ed25519.PublicKey))
}

func (k *Ed25519) Sign(preimage []byte) ([]byte, error) {
	return ed25519.Sign(k.key, preimage), nil
}

func Verify(public [32]byte, preimage, signature []byte) bool {
	return public != ([32]byte{}) && ed25519.Verify(public[:], preimage, signature)
}
