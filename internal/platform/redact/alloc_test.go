//go:build !race

package redact

import (
	"regexp"
	"strings"
	"testing"
)

// Allocating once per match made redacting 16,384 escape sequences cost about 32,800 allocations instead of a dozen.
// The race detector drops sync.Pool entries at random and regexp takes a pooled machine for every match, so counts
// swing by thousands under it; the build constraint leaves this test out there.
func TestDenseMatchesAllocateNoMoreThanRegexpReplacement(t *testing.T) {
	escapes := strings.Repeat("\x1b[m", 16<<10)
	redactor := New("synthetic-known-secret")
	if got := redactor.Text(escapes, 4096); got != "" {
		t.Fatalf("escape sequences survived redaction: %q", got)
	}
	if got := testing.AllocsPerRun(4, func() { redactor.Text(escapes, 4096) }); got > 256 {
		t.Errorf("redacting %d escape sequences allocated %v times", 16<<10, got)
	}
	for _, value := range []string{escapes, strings.Repeat("password=x ", 1<<10), strings.Repeat("Cookie: a\n", 1<<10)} {
		for _, pattern := range []*regexp.Regexp{terminal, privateKey, header, credential} {
			want := testing.AllocsPerRun(4, func() { pattern.ReplaceAllString(value, Mask) })
			// The slack covers a regexp machine reallocated after a collection empties its pool.
			if got := testing.AllocsPerRun(4, func() { replace(pattern, value, Mask) }); got > want+16 {
				t.Errorf("%s on %d bytes: %v allocations, ReplaceAllString needs %v", pattern, len(value), got, want)
			}
		}
	}
}
