// Package secrets implements age envelopes for control-plane storage and node delivery.
package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	maxValue      = 120 * 1024
	maxCiphertext = 128 * 1024
)

var (
	ErrBinding = errors.New("secret binding rejected")
	ErrSeal    = errors.New("secret could not be sealed")
	ErrOpen    = errors.New("secret could not be opened")
	ErrStore   = errors.New("secret persistence failed")
	ErrSink    = errors.New("credential use failed")
)

type Ciphertext struct {
	KeyID string
	Data  []byte
}

func keyID(recipient *age.HybridRecipient) string {
	return recipientID(recipient.String())
}

func recipientID(recipient string) string {
	digest := sha256.Sum256([]byte(recipient))
	return hex.EncodeToString(digest[:])
}

func wrapStorageKey(master age.Recipient, id string, purpose ports.SecretPurpose, identity secretvalue.Value) (Ciphertext, error) {
	if master == nil || purpose == "" {
		return Ciphertext{}, ErrBinding
	}
	var data []byte
	err := identity.Reveal(func(raw []byte) error {
		if _, err := age.ParseHybridIdentity(string(raw)); err != nil {
			return ErrSeal
		}
		var err error
		data, err = seal(master, keyHeader(purpose, id), raw)
		return err
	})
	if err != nil {
		return Ciphertext{}, ErrSeal
	}
	return Ciphertext{KeyID: id, Data: data}, nil
}

func unlockStorageKey(master age.Identity, id string, purpose ports.SecretPurpose, wrapped Ciphertext) (*age.HybridIdentity, error) {
	if master == nil || purpose == "" || id != wrapped.KeyID {
		return nil, ErrBinding
	}
	value, err := open(master, keyHeader(purpose, wrapped.KeyID), wrapped.Data)
	if err != nil {
		return nil, err
	}
	defer value.Destroy()
	var identity *age.HybridIdentity
	if err := value.Reveal(func(raw []byte) error {
		var parseErr error
		identity, parseErr = age.ParseHybridIdentity(string(raw))
		return parseErr
	}); err != nil {
		return nil, ErrOpen
	}
	return identity, nil
}

func keyHeader(purpose ports.SecretPurpose, id string) []byte {
	return []byte("codename/storage-key/v1\x00" + string(purpose) + "\x00" + id)
}

func seal(recipient age.Recipient, header, value []byte) ([]byte, error) {
	if len(value) == 0 || len(value) > maxValue {
		return nil, ErrSeal
	}
	var output bytes.Buffer
	writer, err := age.Encrypt(&output, recipient)
	if err != nil {
		return nil, ErrSeal
	}
	for _, part := range [][]byte{binary.AppendUvarint(nil, uint64(len(header))), header, value} {
		if _, err := writer.Write(part); err != nil {
			return nil, ErrSeal
		}
	}
	if err := writer.Close(); err != nil || output.Len() > maxCiphertext {
		return nil, ErrSeal
	}
	return output.Bytes(), nil
}

func open(identity age.Identity, header, data []byte) (secretvalue.Value, error) {
	if len(data) == 0 || len(data) > maxCiphertext {
		return secretvalue.Value{}, ErrOpen
	}
	reader, err := age.Decrypt(bytes.NewReader(data), identity)
	if err != nil {
		return secretvalue.Value{}, ErrOpen
	}
	prefix := binary.AppendUvarint(nil, uint64(len(header)))
	expected := append(prefix, header...)
	body, err := io.ReadAll(io.LimitReader(reader, int64(len(expected)+maxValue+1)))
	defer clear(body)
	if err != nil || len(body) <= len(expected) || len(body) > len(expected)+maxValue || !bytes.Equal(body[:len(expected)], expected) {
		return secretvalue.Value{}, ErrOpen
	}
	return secretvalue.New(body[len(expected):]), nil
}

func encryptStorage(keys *StorageKeyring, purpose ports.SecretPurpose, binding, raw []byte) (Ciphertext, error) {
	id, recipient, err := keys.recipient(purpose)
	if err != nil || recipient == nil || keyID(recipient) != id {
		return Ciphertext{}, ErrSeal
	}
	data, err := seal(recipient, append(bytes.Clone(binding), id...), raw)
	if err != nil {
		return Ciphertext{}, err
	}
	return Ciphertext{KeyID: id, Data: data}, nil
}

func decryptStorage(keys *StorageKeyring, purpose ports.SecretPurpose, binding []byte, payload Ciphertext) (secretvalue.Value, error) {
	identity, err := keys.identity(purpose, payload.KeyID)
	if err != nil || identity == nil || keyID(identity.Recipient()) != payload.KeyID {
		return secretvalue.Value{}, ErrOpen
	}
	return open(identity, append(bytes.Clone(binding), payload.KeyID...), payload.Data)
}
