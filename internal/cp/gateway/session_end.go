package gateway

import (
	"errors"
	"sync/atomic"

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
