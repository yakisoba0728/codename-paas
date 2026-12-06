package bootstrap

import (
	"crypto/tls"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// A renewal candidate the CP keeps ending without a decision is opened again
// at once, then after the node's reconnect pauses (doubling up to the 30 s
// maximum), instead of every second without bound. A refusal or a diverged
// journal stops it like a reconnect (final reverify, medium).
func TestReplacementCandidateFollowsTheReconnectPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		unavailable := session.EndedByStream(agentwire.Unavailable())
		var pauses []time.Duration
		last := time.Now()
		ready := &renewalConnection{}
		calls := 0
		got, err := defaultReconnect.replacement(t.Context(), func() (*renewalConnection, error) {
			calls++
			now := time.Now()
			if calls > 1 {
				pauses = append(pauses, now.Sub(last))
			}
			last = now
			if calls == 9 {
				return ready, nil
			}
			return nil, unavailable
		})
		want := []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
			16 * time.Second, 30 * time.Second, 30 * time.Second}
		if got != ready || err != nil || !slices.Equal(pauses, want) {
			t.Fatalf("candidate %v, %v after pauses %v; want %v", got != nil, err, pauses, want)
		}
	})
	for _, end := range []error{session.EndedByStream(agentwire.Denied()), session.ErrDiverged} {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			_, err := defaultReconnect.replacement(t.Context(), func() (*renewalConnection, error) {
				calls++
				return nil, end
			})
			if !errors.Is(err, end) || calls != 1 {
				t.Fatalf("candidate ended %v was opened %d times; want one and its end", err, calls)
			}
		})
	}
}

// Followup reverify M4: the gateway refusing the renewed certificate with a
// TLS alert stops the candidate like a permission_denied end; it is not
// opened again.
func TestReplacementCandidateStopsOnATLSRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refused := session.EndedByStream(tls.AlertError(42))
		calls := 0
		_, err := defaultReconnect.replacement(t.Context(), func() (*renewalConnection, error) {
			calls++
			if calls > 1 {
				// Opened again: end the loop so the test fails at once.
				return &renewalConnection{}, nil
			}
			return nil, refused
		})
		if !errors.Is(err, refused) || calls != 1 {
			t.Fatalf("candidate refused by TLS ended %v after %d attempts; want one and its end", err, calls)
		}
	})
}
