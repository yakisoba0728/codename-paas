package secrets

import (
	"context"
	"encoding/hex"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// SealIssued transfers ownership of the value to the sealing boundary.
func (r *StorageKeyring) SealIssued(ctx context.Context, scope model.ScopeRef, step ports.ApprovedStepRef, ref ports.SecretVersionRef, value ports.WriteOnlyValue, intake ports.ProviderMaterialIntake) (ports.SecretVersionRef, error) {
	defer value.Destroy()
	if intake == nil || !validVersion(ref) || (ref.Purpose != "connector" && ref.Purpose != "tailnet-join") ||
		scope.InstallationID == (ports.ID{}) || scope.OrganizationID == (ports.ID{}) ||
		step.Key.OrganizationID != scope.OrganizationID || step.Fence.Key != step.Key {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	material, err := r.SealProviderMaterial(scope, ref, value)
	value.Destroy()
	if err != nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	return intake.AcceptIssued(ctx, step, material)
}

func (r *StorageKeyring) SealProviderMaterial(scope model.ScopeRef, ref ports.SecretVersionRef, value ports.WriteOnlyValue) (ports.SealedProviderMaterial, error) {
	if r == nil || !validVersion(ref) || (ref.Purpose != "connector" && ref.Purpose != "tailnet-join") ||
		scope.InstallationID == (ports.ID{}) || scope.OrganizationID == (ports.ID{}) {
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

func (r *StorageKeyring) CheckIssuedKey(material ports.SealedProviderMaterial) bool {
	id, _, err := r.recipient(material.Version.Purpose)
	return err == nil && id == hex.EncodeToString(material.Sealed.KeyID[:]) &&
		len(material.Sealed.Ciphertext) >= 32 && len(material.Sealed.Ciphertext) <= maxCiphertext
}
