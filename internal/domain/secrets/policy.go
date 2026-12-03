// Package secrets defines policy for write-only, purpose-bound secret versions.
package secrets

import "github.com/codename-dev/codename/internal/ports"

var ErrPolicy = ports.ErrSecretPolicy

func ValidPurpose(purpose ports.SecretPurpose) bool { return ports.ValidSecretPurpose(purpose) }

type Mode = ports.SecretMode

const (
	File   = ports.SecretFile
	Compat = ports.SecretCompat
)

func DeliveryMode(key string, requested Mode, fileOnly bool) (Mode, error) {
	return ports.SecretDeliveryMode(key, requested, fileOnly)
}
