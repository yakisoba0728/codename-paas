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
	reasonInboxDenied          = "inbox-denied"
	reasonInboxUnavailable     = "inbox-unavailable"
	reasonInboxFrameTooLarge   = "inbox-frame-too-large"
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

// undecidedFailure reports a signer call that failed without a decision:
// the IPC call to the signer was dropped or could not be answered (the
// signer answers a database failure as unavailable), or the call's context
// ended. Only these are asked again and end the session as unavailable.
func undecidedFailure(err error) bool {
	return errors.Is(err, cpipc.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) || agentwire.IsUnavailable(err)
}

// deniedByAuthority reports a failure the gateway reads as the authority's
// refusal: cpipc.ErrDenied, a permission_denied end, and any other failure
// that is not known to be undecided. The gateway fails closed, so an error
// it cannot place (an authority that answers a revoked identity with its own
// error) ends the session and refuses its reconnect instead of keeping a
// revoked node connecting again (TestIdleRevocationClosesStream).
func deniedByAuthority(err error) bool {
	return err != nil && !undecidedFailure(err)
}

// authorityEnd is how a signer call's failure ends the session: a failure
// without a decision (a dropped IPC call, the call's deadline) as
// unavailable, so the node connects again, and any other failure as the
// authority's refusal. Neither lets the frame through.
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
