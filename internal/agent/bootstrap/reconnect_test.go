package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// R4: a node whose session the CP ended as unavailable connects again after
// a pause, so it sends its unacknowledged receipts on the next session; a
// refusal or a local failure still ends the node's session at once.
func TestNodeReconnectsOnlyAfterAnUnavailableEnd(t *testing.T) {
	policy := reconnectPolicy{first: time.Millisecond, max: 4 * time.Millisecond, settled: time.Hour}
	unavailable := session.EndedByStream(agentwire.Unavailable())
	refused := session.EndedByStream(agentwire.Denied())
	local := errors.New("journal closed")
	for _, c := range []struct {
		name  string
		ends  []error
		calls int
		want  error
	}{
		{"unavailable then closed", []error{unavailable, unavailable, nil}, 3, nil},
		{"unavailable then refused", []error{unavailable, refused}, 2, refused},
		{"refused", []error{refused}, 1, refused},
		{"local failure", []error{local}, 1, local},
	} {
		t.Run(c.name, func(t *testing.T) {
			var attempts []int
			err := policy.run(t.Context(), func(_ context.Context, attempt int) error {
				attempts = append(attempts, attempt)
				return c.ends[len(attempts)-1]
			})
			if !errors.Is(err, c.want) || err != nil && c.want == nil || len(attempts) != c.calls {
				t.Fatalf("sessions %v ended with %v, want %d sessions and %v", attempts, err, c.calls, c.want)
			}
			for i, attempt := range attempts {
				if attempt != i {
					t.Fatalf("attempts %v; a reconnect reads the installed certificate", attempts)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	err := reconnectPolicy{first: time.Hour, max: time.Hour}.run(ctx, func(context.Context, int) error {
		calls++
		cancel()
		return unavailable
	})
	if calls != 1 || err == nil {
		t.Fatalf("a stopped node connected %d times and ended with %v", calls, err)
	}
}
