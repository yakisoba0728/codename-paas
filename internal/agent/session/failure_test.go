package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// TestFailureReason: a session's end is logged as a fixed label that names
// the failed check, and a labelled failure is still ErrAuthority.
func TestFailureReason(t *testing.T) {
	secret := errors.New("dial tcp 10.0.0.1:443: token=abc")
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "none"},
		{fmt.Errorf("renewal: %w", authorityFailure("lease-policy")), "authority:lease-policy"},
		{ErrAuthority, "authority"},
		{fmt.Errorf("x: %w", ErrDiverged), "journal-diverged"},
		{io.EOF, "stream-closed"},
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "deadline"},
		{agentwire.Denied(), "frame"},
		{secret, "other"},
	} {
		if got := FailureReason(c.err); got != c.want {
			t.Errorf("FailureReason(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	if err := authorityFailure("ack-wait"); !errors.Is(err, ErrAuthority) || !strings.HasPrefix(err.Error(), ErrAuthority.Error()) {
		t.Fatalf("a labelled failure is not ErrAuthority: %v", err)
	}
	if errors.Is(authorityFailure("ack-wait"), ErrDiverged) {
		t.Fatal("a labelled failure matched another error")
	}
}
