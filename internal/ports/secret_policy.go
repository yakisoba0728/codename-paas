package ports

import (
	"errors"
	"regexp"
)

var ErrSecretPolicy = errors.New("invalid secret policy")

var secretKeyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

func ValidSecretPurpose(purpose SecretPurpose) bool {
	switch purpose {
	case "runtime", "build", "registry-pull", "registry-push", "source-key", "webhook",
		"notification", "backup", "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join":
		return true
	default:
		return false
	}
}

type SecretMode string

const (
	SecretFile   SecretMode = "file"
	SecretCompat SecretMode = "compat"
)

func SecretDeliveryMode(key string, requested SecretMode, fileOnly bool) (SecretMode, error) {
	if !secretKeyPattern.MatchString(key) {
		return "", ErrSecretPolicy
	}
	if requested == "" {
		if fileOnly {
			return SecretFile, nil
		}
		return SecretCompat, nil
	}
	if requested == SecretFile || (requested == SecretCompat && !fileOnly) {
		return requested, nil
	}
	return "", ErrSecretPolicy
}
