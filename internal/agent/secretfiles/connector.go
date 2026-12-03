package secretfiles

import (
	"crypto/sha256"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

type ConnectorKey struct {
	identity *age.X25519Identity
	id       work.Digest
}

func ParseConnectorKey(publicKey [32]byte, raw []byte) (ConnectorKey, error) {
	value := secretvalue.New(raw)
	defer value.Destroy()
	identity, err := parseIdentity(publicKey, value)
	if err != nil {
		return ConnectorKey{}, err
	}
	return ConnectorKey{identity: identity, id: sha256.Sum256(publicKey[:])}, nil
}

func (k ConnectorKey) WithToken(sealed []byte, id work.Digest, binding []byte, use func(secretvalue.Value) error) error {
	if k.identity == nil || id != k.id || len(binding) == 0 || len(binding) > 1024 || use == nil {
		return ErrDelivery
	}
	return withDeliveryValue(k.identity, sealed, binding, 4096, func(raw []byte) error {
		token := secretvalue.New(raw)
		defer token.Destroy()
		return use(token)
	})
}
