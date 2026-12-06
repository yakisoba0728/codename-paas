package agentwire

import (
	"errors"
	"testing"
)

// An enrollment call that reached no decision answers unavailable, so the
// node polls again; any other failure stays a refusal (final reverify
// follow-up: enrollmentResponse turned every failure into permission_denied).
func TestEnrollmentResponseKeepsUndecidedFailures(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{Unavailable(), "unavailable"},
		{Denied(), "permission_denied"},
		{errors.New("intake failed"), "permission_denied"},
	} {
		if _, err := enrollmentResponse[EnrollResponse](nil, c.err); StreamEndCode(err) != c.want {
			t.Errorf("enrollment failing with %v answered %s, want %s", c.err, StreamEndCode(err), c.want)
		}
	}
	if _, err := enrollmentResponse[EnrollResponse](nil, nil); !IsDenied(err) {
		t.Fatalf("an empty enrollment answer was not refused: %v", err)
	}
}
