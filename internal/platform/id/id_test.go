package id

import (
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/validate"
)

func TestRandom_CanonicalUUID(t *testing.T) {
	var source IDSource = Random{}
	seen := map[string]bool{}
	for range 128 {
		id, err := source.New()
		if err != nil || validate.UUID(id) != nil || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) || seen[id] {
			t.Fatalf("invalid or duplicate UUID %q, %v", id, err)
		}
		seen[id] = true
	}
}
