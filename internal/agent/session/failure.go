package session

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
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
	case errors.As(err, new(streamEnded)):
		return "stream-ended:" + agentwire.StreamEndCode(err)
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

// streamEnded is a session the control plane ended: err is how the stream's
// receive ended, with the CP's Connect code.
type streamEnded struct{ err error }

func (e streamEnded) Error() string { return "agent stream ended: " + agentwire.StreamEndCode(e.err) }
func (e streamEnded) Unwrap() error { return e.err }

// EndedByStream is the error of a session the control plane ended, with err
// as the stream's receive returned it.
func EndedByStream(err error) error { return streamEnded{err: err} }

// Transient reports a session the control plane ended as unavailable: it
// decided nothing about the node, so the node connects again and sends its
// unacknowledged receipts. A refusal, a diverged journal or any failure the
// node found itself is not transient.
func Transient(err error) bool {
	var end streamEnded
	return errors.As(err, &end) && agentwire.IsUnavailable(end.err)
}

// endRecorder keeps the error the stream's receive ended with.
type endRecorder struct {
	agentwire.Stream
	mu  sync.Mutex
	end error
}

func (r *endRecorder) Receive() (workcodec.Message, error) {
	frame, err := r.Stream.Receive()
	if err != nil {
		r.mu.Lock()
		if r.end == nil {
			r.end = err
		}
		r.mu.Unlock()
	}
	return frame, err
}

// explain names the CP's end of the stream when the session stopped only
// because the stream ended: the receive loop cancels the session, so err is
// then a cancellation or a closed frame channel that hides the CP's code.
func (r *endRecorder) explain(parent context.Context, err error) error {
	r.mu.Lock()
	end := r.end
	r.mu.Unlock()
	if end == nil || errors.Is(end, io.EOF) || parent.Err() != nil ||
		!errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) {
		return err
	}
	return EndedByStream(end)
}
