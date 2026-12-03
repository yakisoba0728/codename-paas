// Package secrets defines policy for write-only, purpose-bound secret versions.
package secrets

import (
	"errors"

	"github.com/codename-dev/codename/internal/ports"
)

var ErrPolicy = errors.New("invalid secret policy")

func ValidPurpose(purpose ports.SecretPurpose) bool {
	return purpose.Valid()
}

type Mode = ports.SecretDeliveryMode

const (
	File   = ports.SecretFile
	Compat = ports.SecretCompat
)

func DeliveryMode(key string, requested Mode, fileOnly bool) (Mode, error) {
	mode, valid := ports.ResolveSecretDelivery(key, string(requested), fileOnly)
	if !valid {
		return "", ErrPolicy
	}
	return Mode(mode), nil
}
