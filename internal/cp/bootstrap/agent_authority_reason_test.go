package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// R4: a signer failure that is not a refusal is logged by a fixed label,
// never by the raw error.
func TestAuthorityFailureReasonIsAFixedLabel(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("lock: %w", context.Canceled), "canceled"},
		{fmt.Errorf("query: %w", context.DeadlineExceeded), "deadline"},
		{cpipc.ErrUnavailable, "unavailable"},
		{errors.New("pq: password=secret"), "store"},
	} {
		if got := authorityFailureReason(c.err); got != c.want {
			t.Errorf("authorityFailureReason(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// A check the signer refuses itself with cpipc.ErrDenied, such as an expired
// certificate, is a refusal: it is answered as denied and not logged as a
// store failure without a decision (final reverify, low).
func TestSignerRefusalIsNotAStoreFailure(t *testing.T) {
	for _, err := range []error{cpipc.ErrDenied, fmt.Errorf("renewal: %w", cpipc.ErrDenied)} {
		if !signerRefusal(err) {
			t.Errorf("signerRefusal(%v) = false; a direct refusal would be logged as reason=%s", err, authorityFailureReason(err))
		}
	}
	for _, err := range []error{cpipc.ErrUnavailable, context.Canceled, errors.New("pq: connection reset")} {
		if signerRefusal(err) {
			t.Errorf("signerRefusal(%v) = true for a failure without a decision", err)
		}
	}
}
