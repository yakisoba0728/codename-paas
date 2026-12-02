package id_test

import (
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRandom_CanonicalUUID(t *testing.T) {
	var source interface{ New() (work.ID, error) } = id.Random{}
	seen := map[work.ID]bool{}
	for range 128 {
		value, err := source.New()
		text := value.String()
		parsed, parseErr := work.ParseID(text)
		if err != nil || parseErr != nil || parsed != value || validate.UUID(text) != nil ||
			text[14] != '4' || !strings.ContainsRune("89ab", rune(text[19])) || seen[value] {
			t.Fatalf("invalid or duplicate UUID %q, %v %v", text, err, parseErr)
		}
		seen[value] = true
	}
}
