package secrets

import (
	"crypto/sha256"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func SealBuildValue(ref ports.SecretVersionRef, public [32]byte, keyID work.Digest, binding []byte,
	value secretvalue.Value) ([]byte, error) {
	if !validVersion(ref) || (ref.Purpose != "source-key" && ref.Purpose != "build" && ref.Purpose != "registry-push") ||
		public == ([32]byte{}) || sha256.Sum256(public[:]) != keyID || len(binding) == 0 || len(binding) > 1024 {
		return nil, ErrBinding
	}
	recipient, err := x25519Recipient(public)
	if err != nil {
		return nil, err
	}
	var sealed []byte
	err = value.Reveal(func(raw []byte) error {
		var err error
		sealed, err = seal(recipient, binding, raw)
		return err
	})
	if err != nil {
		return nil, ErrSeal
	}
	return sealed, nil
}

func SealStoredBuildValue(keys *StorageKeyring, scope model.ScopeRef, ref ports.SecretVersionRef,
	ciphertext ports.StorageCiphertext, public [32]byte, keyID work.Digest, binding []byte) ([]byte, error) {
	if keys == nil || (ref.Purpose != "registry-push" && ref.Purpose != "build") {
		return nil, ErrBinding
	}
	value, err := decryptStorage(keys, ref.Purpose, versionContext(scope, ref), Ciphertext(ciphertext))
	if err != nil {
		return nil, err
	}
	defer value.Destroy()
	return SealBuildValue(ref, public, keyID, binding, value)
}
