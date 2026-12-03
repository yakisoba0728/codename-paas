package ports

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
