package secrets

import (
	"bytes"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// WithBackupCredential opens only an installation-owned backup-purpose version.
// The caller must resolve the version and payload from an approved destination.
func (r *StorageKeyring) WithBackupCredential(scope model.ScopeRef, ref ports.SecretVersionRef, payload ports.StorageCiphertext,
	use func([]byte) error) error {
	if r == nil || use == nil || !validVersion(ref) || ref.Purpose != "backup" ||
		scope.InstallationID == (work.ID{}) || scope.OrganizationID == (work.ID{}) ||
		scope.ProjectID != (work.ID{}) || scope.EnvironmentID != (work.ID{}) {
		return ErrBinding
	}
	value, err := decryptStorage(r, ref.Purpose, versionContext(scope, ref), Ciphertext(payload))
	if err != nil {
		return err
	}
	defer value.Destroy()
	return safeSink(func() error { return value.Reveal(use) })
}

// NewBackupKeyring loads a purpose-specific worker identity.
func NewBackupKeyring(key secretvalue.Value) (*StorageKeyring, error) {
	var identity *age.HybridIdentity
	if err := key.Reveal(func(raw []byte) error {
		var err error
		identity, err = age.ParseHybridIdentity(string(bytes.TrimSpace(raw)))
		return err
	}); err != nil {
		return nil, ErrBinding
	}
	recipient := identity.Recipient()
	return &StorageKeyring{
		active: map[ports.SecretPurpose]*age.HybridRecipient{"backup": recipient},
		read:   map[ports.SecretPurpose]map[string]*age.HybridIdentity{"backup": {keyID(recipient): identity}},
	}, nil
}
