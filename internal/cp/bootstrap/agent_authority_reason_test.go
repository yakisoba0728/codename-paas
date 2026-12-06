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
