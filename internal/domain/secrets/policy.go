// Package secrets defines policy for write-only, purpose-bound secret versions.
package secrets

import (
	"errors"
	"regexp"

	"github.com/codename-dev/codename/internal/ports"
)

var ErrPolicy = errors.New("invalid secret policy")

var keyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

func ValidPurpose(purpose ports.SecretPurpose) bool {
	switch purpose {
	case "runtime", "build", "registry-pull", "registry-push", "source-key", "webhook",
		"notification", "backup", "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join":
		return true
	default:
		return false
	}
}

type Mode string

const (
	File   Mode = "file"
	Compat Mode = "compat"
)

func DeliveryMode(key string, requested Mode, fileOnly bool) (Mode, error) {
	if !keyPattern.MatchString(key) {
		return "", ErrPolicy
	}
	if requested == "" {
		if fileOnly {
			return File, nil
		}
		return Compat, nil
	}
	if requested == File || (requested == Compat && !fileOnly) {
		return requested, nil
	}
	return "", ErrPolicy
}
