package session

import (
	"context"
	"errors"
	"io"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// authorityFailure is ErrAuthority with the name of the check that failed.
// The name is a fixed label, never runtime data, so it can be logged.
type authorityFailure string

func (f authorityFailure) Error() string        { return ErrAuthority.Error() + ": " + string(f) }
func (f authorityFailure) Is(target error) bool { return target == ErrAuthority }

// FailureReason names why a session ended with a fixed label that carries no
// runtime data: the failed authority check, a diverged journal, the stream
// closing, cancellation, or "other".
func FailureReason(err error) string {
	var authority authorityFailure
	switch {
	case err == nil:
		return "none"
	case errors.As(err, &authority):
		return "authority:" + string(authority)
	case errors.Is(err, ErrAuthority):
		return "authority"
	case errors.Is(err, ErrDiverged):
		return "journal-diverged"
	case errors.Is(err, io.EOF):
		return "stream-closed"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, agentwire.ErrFrame):
		return "frame"
	default:
		return "other"
	}
}
