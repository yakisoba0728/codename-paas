package ports

import (
	"regexp"
	"slices"
)

var secretKeyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// SecretPurposes lists every purpose that has its own storage key.
func SecretPurposes() []SecretPurpose {
	return []SecretPurpose{"runtime", "build", "registry-pull", "registry-push", "source-key", "webhook",
		"notification", "backup", "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join"}
}

func (purpose SecretPurpose) Valid() bool {
	return slices.Contains(SecretPurposes(), purpose)
}

// ResolveSecretDelivery resolves the permitted delivery mode of a metadata-only binding.
func ResolveSecretDelivery(key, requested string, fileOnly bool) (string, bool) {
	if !ValidSecretKey(key) {
		return "", false
	}
	if requested == "" {
		if fileOnly {
			return "file", true
		}
		return "compat", true
	}
	if SecretDeliveryMode(requested).Allowed(fileOnly) {
		return requested, true
	}
	return "", false
}
