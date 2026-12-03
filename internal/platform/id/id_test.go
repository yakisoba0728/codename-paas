package id_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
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

func TestNextRejectsUnusableIdentifiers(t *testing.T) {
	if _, err := id.Next(testkit.NewIDs()); !errors.Is(err, errcode.PLATFORM001) || !errors.Is(err, testkit.ErrNoIDs) {
		t.Fatalf("source failure was not reported as a platform failure: %v", err)
	}
	if value, err := id.Next(testkit.NewIDs(work.ID{})); !errors.Is(err, errcode.PLATFORM001) || value != (work.ID{}) {
		t.Fatalf("accepted the zero identifier: %v", err)
	}
	want := work.ID{1}
	if value, err := id.Next(testkit.NewIDs(want)); err != nil || value != want {
		t.Fatalf("Next returned %v: %v", value, err)
	}
}
