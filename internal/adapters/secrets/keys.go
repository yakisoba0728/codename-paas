package secrets

import (
	"fmt"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

// StorageKeyring separates active public recipients from identities opened by a worker.
// Its configuration is immutable after construction.
type StorageKeyring struct {
	active map[ports.SecretPurpose]*age.HybridRecipient
	read   map[ports.SecretPurpose]map[string]*age.HybridIdentity
}

func (*StorageKeyring) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte("[REDACTED]")) }

// GenerateMasterKey returns a public recipient and a write-only private key for
// installation bootstrap to persist in its protected key store.
func GenerateMasterKey() (string, secretvalue.Value, error) {
	master, err := age.GenerateX25519Identity() //nolint:staticcheck // D-021 고정 X25519 설치 마스터 키를 생성한다.
	if err != nil {
		return "", secretvalue.Value{}, ErrSeal
	}
	raw := []byte(master.String())
	defer clear(raw)
	return master.Recipient().String(), secretvalue.New(raw), nil
}

// GenerateStorageKey returns a public recipient and an identity already sealed
// to the installation master and purpose. It never exports an unwrapped key.
func GenerateStorageKey(masterRecipient string, purpose ports.SecretPurpose) (string, Ciphertext, error) {
	var recipient age.Recipient
	if x25519, err := age.ParseX25519Recipient(masterRecipient); err == nil { //nolint:staticcheck // D-021 설치 마스터 키의 공개 수신 키다.
		recipient = x25519
	} else if hybrid, err := age.ParseHybridRecipient(masterRecipient); err == nil {
		recipient = hybrid
	}
	if recipient == nil || purpose == "" {
		return "", Ciphertext{}, ErrBinding
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", Ciphertext{}, ErrSeal
	}
	raw := []byte(identity.String())
	defer clear(raw)
	value := secretvalue.New(raw)
	defer value.Destroy()
	wrapped, err := wrapStorageKey(recipient, recipientID(masterRecipient), purpose, value)
	if err != nil {
		return "", Ciphertext{}, err
	}
	return identity.Recipient().String(), wrapped, nil
}

func NewPublicKeyring(active map[ports.SecretPurpose]string) (*StorageKeyring, error) {
	ring := &StorageKeyring{active: make(map[ports.SecretPurpose]*age.HybridRecipient, len(active))}
	for purpose, encoded := range active {
		recipient, err := age.ParseHybridRecipient(encoded)
		if err != nil || purpose == "" {
			return nil, ErrBinding
		}
		ring.active[purpose] = recipient
	}
	return ring, nil
}

// Unlock returns a separate worker keyring. Wrapped identities may include retired
// storage keys for reading existing versions. Each is bound to its configured purpose.
func (r *StorageKeyring) Unlock(masterKey secretvalue.Value, wrapped map[ports.SecretPurpose][]Ciphertext) (*StorageKeyring, error) {
	var master age.Identity
	var masterID string
	if err := masterKey.Reveal(func(raw []byte) error {
		switch {
		case len(raw) == 0:
			return ErrBinding
		default:
			x25519, err := age.ParseX25519Identity(string(raw))
			if err == nil {
				master, masterID = x25519, recipientID(x25519.Recipient().String())
				return nil
			}
			hybrid, err := age.ParseHybridIdentity(string(raw))
			if err != nil {
				return ErrBinding
			}
			master, masterID = hybrid, keyID(hybrid.Recipient())
			return nil
		}
	}); err != nil {
		return nil, ErrBinding
	}
	unlocked := &StorageKeyring{active: r.active, read: make(map[ports.SecretPurpose]map[string]*age.HybridIdentity, len(wrapped))}
	for purpose, purposeKeys := range wrapped {
		identities := make(map[string]*age.HybridIdentity, len(purposeKeys))
		for _, ciphertext := range purposeKeys {
			identity, err := unlockStorageKey(master, masterID, purpose, ciphertext)
			if err != nil {
				return nil, err
			}
			identities[keyID(identity.Recipient())] = identity
		}
		unlocked.read[purpose] = identities
	}
	return unlocked, nil
}

// CheckActive verifies that the worker can open versions sealed to every active recipient.
func (r *StorageKeyring) CheckActive() error {
	for purpose, recipient := range r.active {
		if _, err := r.identity(purpose, keyID(recipient)); err != nil {
			return err
		}
	}
	return nil
}

func (r *StorageKeyring) recipient(purpose ports.SecretPurpose) (string, *age.HybridRecipient, error) {
	recipient := r.active[purpose]
	if recipient == nil {
		return "", nil, ErrBinding
	}
	return keyID(recipient), recipient, nil
}

func (r *StorageKeyring) identity(purpose ports.SecretPurpose, id string) (*age.HybridIdentity, error) {
	identity := r.read[purpose][id]
	if identity == nil {
		return nil, ErrBinding
	}
	return identity, nil
}
