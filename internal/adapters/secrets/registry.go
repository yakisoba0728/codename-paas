package secrets

import (
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// WithRegistryPull opens a purpose-bound organization version for one in-memory use.
func (r *StorageKeyring) WithRegistryPull(scope model.ScopeRef, version ports.SecretVersionRef, payload ports.StorageCiphertext,
	use func(secretvalue.Value) error,
) error {
	if r == nil || scope.InstallationID == (work.ID{}) || scope.OrganizationID == (work.ID{}) ||
		scope.ProjectID != (work.ID{}) || scope.EnvironmentID != (work.ID{}) ||
		!validVersion(version) || version.Purpose != "registry-pull" || use == nil {
		return ErrBinding
	}
	value, err := decryptStorage(r, version.Purpose, versionContext(scope, version), Ciphertext(payload))
	if err != nil {
		return err
	}
	defer value.Destroy()
	return safeSink(func() error { return use(value) })
}
