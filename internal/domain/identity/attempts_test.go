package identity

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

type attemptClock struct{ now time.Time }

func (c attemptClock) Now() time.Time { return c.now }

func TestAnonymousLoginCeilings(t *testing.T) {
	s := Service{clock: attemptClock{now: time.Now()}}
	source := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	for i := range sourceAttempts {
		if !s.loginAllowed(fmt.Sprint(i), source) {
			t.Fatalf("source quota exhausted at %d", i)
		}
	}
	if s.loginAllowed("next", source) || s.loginAllowed("next", netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Fatal("source quota can be exceeded")
	}
	for i := sourceAttempts; i < globalAttempts; i++ {
		if !s.loginAllowed(fmt.Sprint(i), netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})) {
			t.Fatalf("global quota exhausted at %d", i)
		}
	}
	if s.loginAllowed("next", netip.AddrFrom4([4]byte{192, 0, 2, 250})) {
		t.Fatal("global quota can be exceeded")
	}
	if !s.accountLoginAllowed("owner", source) {
		t.Fatal("anonymous quota consumed the registered account quota")
	}
}
