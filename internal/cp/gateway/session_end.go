package gateway

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// Fixed labels that name why the gateway refused a session check. They carry
// no runtime data, so the session end warning can print them.
const (
	reasonCertExpired          = "cert-expired"
	reasonAuthorityDenied      = "authority-denied"
	reasonAuthorityUnavailable = "authority-unavailable"
	reasonQuarantineActive     = "quarantine-active"
	reasonQuarantineError      = "quarantine-error"
	reasonReceiptMismatch      = "receipt-mismatch"
	reasonAckUnavailable       = "ack-unavailable"
	reasonSuperseded           = "superseded"
)

// sessionEnd is the error the gateway ends a session with, labelled by the
// fixed reason it refused; the Connect code stays that of err.
type sessionEnd struct {
	reason string
	err    error
}

func (e sessionEnd) Error() string { return e.err.Error() }
func (e sessionEnd) Unwrap() error { return e.err }

func ended(reason string, err error) error { return sessionEnd{reason: reason, err: err} }

// endReason is the fixed label of a labelled session end, or "none".
func endReason(err error) string {
	var end sessionEnd
	if errors.As(err, &end) {
		return end.reason
	}
	return "none"
}

// sessionFailure keeps the labelled check failure that canceled a
// connection, so the relay ends the stream with it instead of a bare refusal.
type sessionFailure struct{ end atomic.Pointer[sessionEnd] }

func (f *sessionFailure) record(err error) {
	var end sessionEnd
	if errors.As(err, &end) {
		f.end.CompareAndSwap(nil, &end)
	}
}

func (f *sessionFailure) cause() error {
	if end := f.end.Load(); end != nil {
		return *end
	}
	return nil
}

// deniedByAuthority reports a refusal the signer decided, as opposed to a
// check that failed without a decision (an IPC or database failure).
func deniedByAuthority(err error) bool {
	return errors.Is(err, cpipc.ErrDenied) || agentwire.IsDenied(err)
}

// authorityEnd is how a signer call's failure ends the session: a refusal
// the authority decided as permission_denied, any other failure (a dropped
// IPC call, a database error, the call's deadline) as unavailable, so the
// node connects again. Neither lets the frame through.
func authorityEnd(err error) error {
	if deniedByAuthority(err) {
		return ended(reasonAuthorityDenied, agentwire.Denied())
	}
	return ended(reasonAuthorityUnavailable, agentwire.Unavailable())
}

// checkRetry is the first pause before the gateway repeats a session check
// that failed without a decision; the pause doubles up to checkRetryMax.
const (
	checkRetry    = 50 * time.Millisecond
	checkRetryMax = time.Second
)

// retryCheck runs one session check until it passes, the authority refuses
// it (a sessionEnd), or ctx ends. A failure without a decision, such as a
// signer IPC call that was dropped or a database error, is asked again
// within ctx and then ends the session as unavailable with reason, never as
// a refusal: the node reconnects and sends its unacknowledged receipts again.
// The check never passes without the authority's answer.
func retryCheck(ctx context.Context, reason string, check func(context.Context) error) error {
	delay := checkRetry
	for {
		err := check(ctx)
		var end sessionEnd
		if err == nil || errors.As(err, &end) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ended(reason, agentwire.Unavailable())
		case <-timer.C:
		}
		delay = min(2*delay, checkRetryMax)
	}
}
