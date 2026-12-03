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
	if !ports.ValidSecretKey(key) {
		return "", ErrPolicy
	}
	if requested == "" {
		if fileOnly {
			return File, nil
		}
		return Compat, nil
	}
	if requested.Allowed(fileOnly) {
		return requested, nil
	}
	return "", ErrPolicy
}
