package ports

import "regexp"

var secretKeyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

func (purpose SecretPurpose) Valid() bool {
	switch purpose {
	case "runtime", "build", "registry-pull", "registry-push", "source-key", "webhook",
		"notification", "backup", "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join":
		return true
	default:
		return false
	}
}

// ResolveSecretDelivery resolves the permitted delivery mode of a metadata-only binding.
func ResolveSecretDelivery(key, requested string, fileOnly bool) (string, bool) {
	if !secretKeyPattern.MatchString(key) {
		return "", false
	}
	if requested == "" {
		if fileOnly {
			return "file", true
		}
		return "compat", true
	}
	if requested == "file" || (requested == "compat" && !fileOnly) {
		return requested, true
	}
	return "", false
}
