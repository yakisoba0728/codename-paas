package secrets

import (
	"fmt"
	"maps"
	"slices"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

// StorageKeyring separates active public recipients from identities opened by a worker.
// Its configuration is immutable after construction.
type StorageKeyring struct {
	active      map[ports.SecretPurpose]*age.HybridRecipient
	read        map[ports.SecretPurpose]map[string]*age.HybridIdentity
	compromised map[ports.SecretPurpose][]string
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
	master, err := unlockedMaster(masterKey)
	if err != nil {
		return nil, err
	}
	unlocked := &StorageKeyring{active: r.active, read: make(map[ports.SecretPurpose]map[string]*age.HybridIdentity, len(wrapped))}
	for purpose, purposeKeys := range wrapped {
		for _, ciphertext := range purposeKeys {
			if _, _, err := unlocked.open(master, purpose, ciphertext); err != nil {
				return nil, err
			}
		}
	}
	return unlocked, nil
}

// open adds one wrapped purpose key to the read set and returns its derived ID.
func (r *StorageKeyring) open(master *age.HybridIdentity, purpose ports.SecretPurpose, wrapped Ciphertext) (string, *age.HybridIdentity, error) {
	identity, err := unlockStorageKey(master, purpose, wrapped)
	if err != nil {
		return "", nil, err
	}
	id := keyID(identity.Recipient())
	if r.read[purpose][id] != nil {
		return "", nil, ErrBinding
	}
	if r.read[purpose] == nil {
		r.read[purpose] = make(map[string]*age.HybridIdentity)
	}
	r.read[purpose][id] = identity
	return id, identity, nil
}

func unlockedMaster(value secretvalue.Value) (*age.HybridIdentity, error) {
	var key *age.HybridIdentity
	if err := value.Reveal(func(raw []byte) error {
		var err error
		key, err = parseStorageIdentity(string(raw))
		return err
	}); err != nil {
		return nil, ErrBinding
	}
	return key, nil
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

// StorageKeyState is a purpose key's manifest state. Workers open every state,
// but the API seals only to active and ordinary retired keys.
type StorageKeyState string

const (
	StorageKeyActive      StorageKeyState = "active"
	StorageKeyRetired     StorageKeyState = "retired"
	StorageKeyCompromised StorageKeyState = "compromised"
)

// WrappedStorageKey is a worker manifest entry. KeyID identifies the purpose
// key, while Wrapped.KeyID identifies the installation master used to wrap it.
type WrappedStorageKey struct {
	Purpose ports.SecretPurpose `json:"-"`
	KeyID   string              `json:"key_id"`
	Wrapped Ciphertext          `json:"wrapped"`
	State   StorageKeyState     `json:"state"`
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
		keys := ports.SecretKeyIDs{Active: keyID(active), Compromised: slices.Clone(r.compromised[purpose])}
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

// UnlockStorageManifest opens a manifest whose every purpose is valid.
func UnlockStorageManifest(master secretvalue.Value, entries []WrappedStorageKey) (*StorageKeyring, error) {
	keys, failed, err := UnlockStoragePurposes(master, entries)
	if err != nil || len(entries) == 0 || len(failed) > 0 {
		return nil, ErrBinding
	}
	return keys, nil
}

// UnlockStoragePurposes opens each purpose separately and binds every identity
// to its recorded ID and state. A purpose with an entry that does not open, a
// repeated or mismatched ID, an unknown state, or other than one active key is
// left out and returned in failed, so the other purposes stay usable.
func UnlockStoragePurposes(master secretvalue.Value, entries []WrappedStorageKey) (*StorageKeyring, []ports.SecretPurpose, error) {
	key, err := unlockedMaster(master)
	if err != nil {
		return nil, nil, ErrBinding
	}
	byPurpose := make(map[ports.SecretPurpose][]WrappedStorageKey)
	for _, entry := range entries {
		byPurpose[entry.Purpose] = append(byPurpose[entry.Purpose], entry)
	}
	worker := &StorageKeyring{
		active:      make(map[ports.SecretPurpose]*age.HybridRecipient),
		read:        make(map[ports.SecretPurpose]map[string]*age.HybridIdentity),
		compromised: make(map[ports.SecretPurpose][]string),
	}
	var failed []ports.SecretPurpose
	owners := make(map[string][]ports.SecretPurpose)
	for purpose, purposeEntries := range byPurpose {
		if !worker.openPurpose(key, purpose, purposeEntries) {
			failed = append(failed, purpose)
			continue
		}
		for id := range worker.read[purpose] {
			owners[id] = append(owners[id], purpose)
		}
	}
	// An identity that opens for two purposes is not bound to either.
	for _, purposes := range owners {
		if len(purposes) > 1 {
			failed = append(failed, purposes...)
		}
	}
	slices.Sort(failed)
	failed = slices.Compact(failed)
	return worker.Without(failed...), failed, nil
}

// openPurpose adds one purpose only when all of its entries are valid.
func (r *StorageKeyring) openPurpose(master *age.HybridIdentity, purpose ports.SecretPurpose, entries []WrappedStorageKey) bool {
	opened := &StorageKeyring{read: make(map[ports.SecretPurpose]map[string]*age.HybridIdentity)}
	var active *age.HybridRecipient
	var compromised []string
	for _, entry := range entries {
		id, identity, err := opened.open(master, purpose, entry.Wrapped)
		if err != nil || id != entry.KeyID {
			return false
		}
		switch entry.State {
		case StorageKeyActive:
			if active != nil {
				return false
			}
			active = identity.Recipient()
		case StorageKeyCompromised:
			compromised = append(compromised, id)
		case StorageKeyRetired:
		default:
			return false
		}
	}
	if active == nil {
		return false
	}
	slices.Sort(compromised)
	r.active[purpose], r.read[purpose] = active, opened.read[purpose]
	if len(compromised) > 0 {
		r.compromised[purpose] = compromised
	}
	return true
}

// Without returns a keyring that no longer opens or seals for purposes.
func (r *StorageKeyring) Without(purposes ...ports.SecretPurpose) *StorageKeyring {
	kept := &StorageKeyring{active: maps.Clone(r.active), read: maps.Clone(r.read), compromised: maps.Clone(r.compromised)}
	for _, purpose := range purposes {
		delete(kept.active, purpose)
		delete(kept.read, purpose)
		delete(kept.compromised, purpose)
	}
	return kept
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

func (r *StorageKeyring) CanOpen(purpose ports.SecretPurpose) bool {
	return len(r.read[purpose]) > 0
}
