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

func ValidSecretKey(key string) bool {
	return secretKeyPattern.MatchString(key)
}

type SecretDeliveryMode string

const (
	SecretFile   SecretDeliveryMode = "file"
	SecretCompat SecretDeliveryMode = "compat"
)

func (mode SecretDeliveryMode) Allowed(fileOnly bool) bool {
	return mode == SecretFile || (mode == SecretCompat && !fileOnly)
}
