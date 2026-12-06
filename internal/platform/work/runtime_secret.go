package work

import (
	"regexp"
	"strings"
	"time"
)

const (
	RuntimeSecretPurpose = "runtime"
	MaxRuntimeSecrets    = 500
	MaxRuntimeSecretSize = 120 << 10
	// Only authenticated ciphertext can wait this long for the other inputs.
	RuntimeSecretStagingTTL = 30 * time.Minute
)

var runtimeSecretKey = regexp.MustCompile("^[A-Z_][A-Z0-9_]{0,63}$")

// RuntimeSecret is a version reference suitable for a signed workload input.
type RuntimeSecret struct {
	Key     string
	Version ID
	Compat  bool
}

func ValidRuntimeSecretKey(key string) bool { return runtimeSecretKey.MatchString(key) }

func ValidRuntimeSecrets(refs []RuntimeSecret) bool {
	if len(refs) > MaxRuntimeSecrets {
		return false
	}
	env := make(map[string]bool, len(refs))
	keys := make(map[string]bool, len(refs))
	for _, ref := range refs {
		if !ValidRuntimeSecretKey(ref.Key) || ref.Version == (ID{}) || keys[ref.Key] {
			return false
		}
		keys[ref.Key] = true
		name := ref.Key
		if !ref.Compat {
			name += "_FILE"
		}
		if env[name] {
			return false
		}
		env[name] = true
	}
	for _, ref := range refs {
		if other, ok := strings.CutSuffix(ref.Key, "_FILE"); ok && keys[other] {
			return false
		}
	}
	return true
}
