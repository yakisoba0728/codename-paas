package agentwire

import (
	"fmt"
	"io"
	"testing"

	"connectrpc.com/connect"
)

// TestStreamEndCode: how a stream ended is a fixed label, never the raw error.
func TestStreamEndCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{io.EOF, "eof"},
		{fmt.Errorf("read: %w", io.EOF), "eof"},
		{Denied(), "permission_denied"},
		{Unavailable(), "unavailable"},
		{connect.NewError(connect.CodeDeadlineExceeded, fmt.Errorf("secret detail")), "deadline_exceeded"},
		{fmt.Errorf("token=abc"), "unknown"},
	} {
		if got := StreamEndCode(c.err); got != c.want {
			t.Errorf("StreamEndCode(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
