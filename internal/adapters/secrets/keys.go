package secrets

import (
	"fmt"
	"slices"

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
	master, err := age.GenerateHybridIdentity()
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
	recipient, err := parseStorageRecipient(masterRecipient)
	if err != nil || purpose == "" {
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
	wrapped, err := wrapStorageKey(recipient, purpose, value)
	if err != nil {
		return "", Ciphertext{}, err
	}
	return identity.Recipient().String(), wrapped, nil
}

func NewPublicKeyring(active map[ports.SecretPurpose]string) (*StorageKeyring, error) {
	ring := &StorageKeyring{active: make(map[ports.SecretPurpose]*age.HybridRecipient, len(active))}
	for purpose, encoded := range active {
		recipient, err := parseStorageRecipient(encoded)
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
	var master *age.HybridIdentity
	if err := masterKey.Reveal(func(raw []byte) error {
		var err error
		master, err = parseStorageIdentity(string(raw))
		return err
	}); err != nil {
		return nil, ErrBinding
	}
	unlocked := &StorageKeyring{active: r.active, read: make(map[ports.SecretPurpose]map[string]*age.HybridIdentity, len(wrapped))}
	for purpose, purposeKeys := range wrapped {
		identities := make(map[string]*age.HybridIdentity, len(purposeKeys))
		for _, ciphertext := range purposeKeys {
			identity, err := unlockStorageKey(master, purpose, ciphertext)
			if err != nil {
				return nil, err
			}
			id := keyID(identity.Recipient())
			if identities[id] != nil {
				return nil, ErrBinding
			}
			identities[id] = identity
		}
		unlocked.read[purpose] = identities
	}
	return unlocked, nil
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

func parseStorageRecipient(encoded string) (*age.HybridRecipient, error) {
	recipient, err := age.ParseHybridRecipient(encoded)
	if err != nil {
		return nil, ErrBinding
	}
	return recipient, nil
}

func parseStorageIdentity(encoded string) (*age.HybridIdentity, error) {
	identity, err := age.ParseHybridIdentity(encoded)
	if err != nil {
		return nil, ErrBinding
	}
	return identity, nil
}

// WrappedStorageKey is a worker manifest entry. KeyID identifies the purpose
// key, while Wrapped.KeyID identifies the installation master used to wrap it.
type WrappedStorageKey struct {
	Purpose ports.SecretPurpose `json:"-"`
	KeyID   string              `json:"key_id"`
	Wrapped Ciphertext          `json:"wrapped"`
	Active  bool                `json:"active"`
}

func StorageKeyID(encoded string) (string, error) {
	recipient, err := parseStorageRecipient(encoded)
	if err != nil {
		return "", err
	}
	return keyID(recipient), nil
}

func (r *StorageKeyring) ActiveKeyIDs() map[ports.SecretPurpose]string {
	ids := make(map[ports.SecretPurpose]string, len(r.active))
	for purpose, recipient := range r.active {
		ids[purpose] = keyID(recipient)
	}
	return ids
}

// KeyIDs exposes only the fingerprints derived from the unlocked identities.
func (r *StorageKeyring) KeyIDs() map[ports.SecretPurpose]ports.SecretKeyIDs {
	ids := make(map[ports.SecretPurpose]ports.SecretKeyIDs, len(r.read))
	for purpose, identities := range r.read {
		active := r.active[purpose]
		if active == nil {
			continue
		}
		keys := ports.SecretKeyIDs{Active: keyID(active)}
		for id := range identities {
			if id != keys.Active {
				keys.Retired = append(keys.Retired, id)
			}
		}
		slices.Sort(keys.Retired)
		ids[purpose] = keys
	}
	return ids
}

// UnlockStorageManifest validates the recorded IDs against the decrypted
// identities and keeps retired keys in the read set.
func UnlockStorageManifest(master secretvalue.Value, entries []WrappedStorageKey) (*StorageKeyring, error) {
	if len(entries) == 0 {
		return nil, ErrBinding
	}
	wrapped := make(map[ports.SecretPurpose][]Ciphertext)
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.Purpose == "" || entry.KeyID == "" || seen[entry.KeyID] {
			return nil, ErrBinding
		}
		seen[entry.KeyID] = true
		wrapped[entry.Purpose] = append(wrapped[entry.Purpose], entry.Wrapped)
	}
	public := &StorageKeyring{active: make(map[ports.SecretPurpose]*age.HybridRecipient)}
	worker, err := public.Unlock(master, wrapped)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		identity, err := worker.identity(entry.Purpose, entry.KeyID)
		if err != nil {
			return nil, ErrBinding
		}
		if entry.Active {
			if worker.active[entry.Purpose] != nil {
				return nil, ErrBinding
			}
			worker.active[entry.Purpose] = identity.Recipient()
		}
	}
	if len(worker.active) != len(wrapped) {
		return nil, ErrBinding
	}
	return worker, nil
}

// MasterRecipient derives the installation's public recipient from its master key.
func MasterRecipient(master secretvalue.Value) (string, error) {
	var recipient string
	err := master.Reveal(func(raw []byte) error {
		identity, err := parseStorageIdentity(string(raw))
		if err != nil {
			return err
		}
		recipient = identity.Recipient().String()
		return nil
	})
	return recipient, err
}

// ActiveRecipients returns the public recipients derived from this keyring.
func (r *StorageKeyring) ActiveRecipients() map[ports.SecretPurpose]string {
	recipients := make(map[ports.SecretPurpose]string, len(r.active))
	for purpose, recipient := range r.active {
		recipients[purpose] = recipient.String()
	}
	return recipients
}
