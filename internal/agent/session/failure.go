package session

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// authorityFailure is ErrAuthority with the name of the check that failed.
// The name is a fixed label, never runtime data, so it can be logged.
type authorityFailure string

func (f authorityFailure) Error() string        { return ErrAuthority.Error() + ": " + string(f) }
func (f authorityFailure) Is(target error) bool { return target == ErrAuthority }

// unanswered is a session the node ended because the CP answered a frame
// neither with its answer nor by ending the stream within the node's wait.
// The CP decided nothing, so the node connects again (Transient). The value
// is a fixed label naming the wait.
type unanswered string

func (u unanswered) Error() string {
	return "agent session: no answer from the control plane: " + string(u)
}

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
	case errors.As(err, new(unanswered)):
		var wait unanswered
		errors.As(err, &wait)
		return "unanswered:" + string(wait)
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

// Transient reports a session whose stream ended without a decision about
// the node: the CP ended it as unavailable, the transport failed or closed
// it (a reset, an EOF, a timeout), or the CP left a frame unanswered past
// the node's wait. The node connects again and sends its unacknowledged
// receipts. A refusal, a failed authentication or TLS trust, a diverged
// journal and any failure the node found itself are not transient.
func Transient(err error) bool {
	var end streamEnded
	return errors.As(err, &end) && undecidedEnd(end.err) || errors.As(err, new(unanswered))
}

// undecidedEnd reports a stream end that carries no decision about the node.
func undecidedEnd(err error) bool {
	if trustFailure(err) {
		return false
	}
	switch agentwire.StreamEndCode(err) {
	case "unavailable", "eof", "unknown", "internal", "canceled", "deadline_exceeded", "aborted", "resource_exhausted":
		return true
	}
	return false
}

// trustFailure reports a TLS failure: the gateway's certificate did not
// verify against the pinned root, or the gateway refused the node's
// certificate during the handshake (a remote alert, as for an expired or
// revoked certificate). Both are decisions, not a transport that may recover.
func trustFailure(err error) bool {
	var op *net.OpError
	return errors.As(err, new(*tls.CertificateVerificationError)) || errors.As(err, new(tls.AlertError)) ||
		errors.As(err, &op) && op.Op == "remote error"
}

// Refused reports a session the control plane ended with a decision about
// the node, after which it does not connect again: a refusal
// (permission_denied), or a TLS trust failure (the gateway refused the
// node's certificate with an alert, or its own did not verify).
func Refused(err error) bool {
	var end streamEnded
	return errors.As(err, &end) && decidedEnd(end.err)
}

// decidedEnd reports a stream end that is a decision about the node.
func decidedEnd(err error) bool {
	return agentwire.IsDenied(err) || trustFailure(err)
}

// handshakeEnd names how the stream ended during the handshake: with the
// CP's code (a check that reached no decision ends it as unavailable, a
// refusal as permission_denied) or with a transport failure. The node tells
// them apart to connect again (Transient). A session the node canceled
// keeps its cancellation, unless the CP's decision ended the stream first.
func handshakeEnd(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil && !decidedEnd(err) {
		return err
	}
	return EndedByStream(err)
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
	if end == nil || parent.Err() != nil ||
		!errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) {
		return err
	}
	return EndedByStream(end)
}
