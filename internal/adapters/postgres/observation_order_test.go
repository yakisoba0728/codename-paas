package postgres

import (
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestGitHubLookupResponseShapes(t *testing.T) {
	for _, item := range []struct {
		head ports.GitHubHeadObservation
		sha  string
		ok   bool
	}{
		{ports.GitHubHeadObservation{}, strings.Repeat("1", 40), true},
		{ports.GitHubHeadObservation{}, strings.Repeat("0", 40), false},
		{ports.GitHubHeadObservation{NotModified: true, ETag: `"a"`}, "", true},
		{ports.GitHubHeadObservation{NotModified: true}, "", false},
		{ports.GitHubHeadObservation{NotModified: true, ETag: `"a"`}, strings.Repeat("1", 40), false},
		{ports.GitHubHeadObservation{Failed: true}, "", true},
		{ports.GitHubHeadObservation{Failed: true, ETag: `"a"`}, "", false},
	} {
		if result := validLookupObservation(item.head, item.sha); result != item.ok {
			t.Fatalf("lookup shape %+v with commit %q: %t", item.head, item.sha, result)
		}
	}
}
