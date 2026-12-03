package secrets

import (
	"context"
	"encoding/hex"

	"filippo.io/age"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// SealIssued transfers ownership of the value to the sealing boundary.
func (r *StorageKeyring) SealIssued(ctx context.Context, approved ports.ApprovedProviderMaterial, value ports.WriteOnlyValue, intake ports.ProviderMaterialIntake) (ports.SecretVersionRef, error) {
	defer value.Destroy()
	if intake == nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	material, err := r.sealProviderMaterial(approved, value)
	value.Destroy()
	if err != nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	version, err := intake.AcceptIssued(ctx, approved.Step, material)
	if err == nil && version != material.Version {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	return version, err
}

func (r *StorageKeyring) sealProviderMaterial(approved ports.ApprovedProviderMaterial, value ports.WriteOnlyValue) (ports.SealedProviderMaterial, error) {
	scope, ref, step := approved.Scope, approved.Version, approved.Step
	if r == nil || !validVersion(ref) || (ref.Purpose != "connector" && ref.Purpose != "tailnet-join") ||
		scope.InstallationID == (ports.ID{}) || scope.OrganizationID == (ports.ID{}) ||
		step.Key.OrganizationID != scope.OrganizationID || !validStep(step) {
		return ports.SealedProviderMaterial{}, ErrBinding
	}
	var payload Ciphertext
	err := value.Reveal(func(raw []byte) error {
		var err error
		payload, err = encryptStorage(r, ref.Purpose, versionContext(scope, ref), raw)
		return err
	})
	if err != nil {
		return ports.SealedProviderMaterial{}, ErrSeal
	}
	var digest ports.Digest
	if size, err := hex.Decode(digest[:], []byte(payload.KeyID)); err != nil || size != len(digest) {
		return ports.SealedProviderMaterial{}, ErrSeal
	}
	return ports.SealedProviderMaterial{Version: ref, Sealed: ports.SealedValue{KeyID: digest, Ciphertext: payload.Data}}, nil
}

// ForProviderIssuance exposes only the public recipients for provider-issued values.
func (r *StorageKeyring) ForProviderIssuance() *StorageKeyring {
	if r == nil {
		return nil
	}
	connector, join := r.active["connector"], r.active["tailnet-join"]
	if connector == nil && join == nil {
		return nil
	}
	return &StorageKeyring{active: map[ports.SecretPurpose]*age.HybridRecipient{"connector": connector, "tailnet-join": join}}
}

func (r *StorageKeyring) CheckIssuedKey(material ports.SealedProviderMaterial) bool {
	id, _, err := r.recipient(material.Version.Purpose)
	return err == nil && id == hex.EncodeToString(material.Sealed.KeyID[:]) &&
		len(material.Sealed.Ciphertext) >= 32 && len(material.Sealed.Ciphertext) <= maxCiphertext
}
