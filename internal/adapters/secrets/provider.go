package secrets

import (
	"context"
	"encoding/hex"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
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

func (r *StorageKeyring) CheckIssuedKey(material ports.SealedProviderMaterial) bool {
	id, _, err := r.recipient(material.Version.Purpose)
	return err == nil && id == hex.EncodeToString(material.Sealed.KeyID[:]) &&
		len(material.Sealed.Ciphertext) >= 32 && len(material.Sealed.Ciphertext) <= maxCiphertext
}

// WithProviderVersion exposes only the selected purpose-bound value to the
// worker callback. The worker resolves its authorization and ciphertext first.
func (r *StorageKeyring) WithProviderVersion(scope model.ScopeRef, ref ports.SecretVersionRef,
	payload ports.StorageCiphertext, use func(secretvalue.Value) error) error {
	if r == nil || !validVersion(ref) || scope.InstallationID == (ports.ID{}) ||
		scope.OrganizationID == (ports.ID{}) || use == nil {
		return errcode.SECRET001
	}
	switch ref.Purpose {
	case "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join":
	default:
		return errcode.SECRET001
	}
	value, err := decryptStorage(r, ref.Purpose, versionContext(scope, ref), Ciphertext{KeyID: payload.KeyID, Data: payload.Data})
	if err != nil {
		return errcode.SECRET001
	}
	defer value.Destroy()
	return safeSink(func() error { return use(value) })
}

// WithRecoveryProviderCredential opens only the current approved account credential.
func (r *StorageKeyring) WithRecoveryProviderCredential(scope model.ScopeRef, ref ports.SecretVersionRef,
	payload ports.StorageCiphertext, use func(secretvalue.Value) error) error {
	if scope.ProjectID != (ports.ID{}) || scope.EnvironmentID != (ports.ID{}) ||
		(ref.Purpose != "provider-cloudflare" && ref.Purpose != "provider-tailscale") {
		return errcode.SECRET001
	}
	return r.WithProviderVersion(scope, ref, payload, use)
}

func (r *StorageKeyring) SealConnectorForEdge(scope model.ScopeRef, version ports.SecretVersionRef,
	payload ports.StorageCiphertext, public [32]byte, header []byte) ([]byte, error) {
	if version.Purpose != "connector" || len(header) == 0 || len(header) > 1024 {
		return nil, ErrBinding
	}
	recipient, err := x25519Recipient(public)
	if err != nil {
		return nil, err
	}
	var sealed []byte
	err = r.WithProviderVersion(scope, version, payload, func(token secretvalue.Value) error {
		return token.Reveal(func(raw []byte) error {
			var err error
			sealed, err = seal(recipient, header, raw)
			return err
		})
	})
	return sealed, err
}
