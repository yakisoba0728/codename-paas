package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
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

func TestRegisteredAccountQuotaUsesDirectSource(t *testing.T) {
	s := Service{clock: attemptClock{now: time.Now()}}
	source := netip.MustParseAddr("192.0.2.1")
	for range accountAttempts {
		if !s.accountLoginAllowed("owner", source) {
			t.Fatal("registered account quota exhausted early")
		}
	}
	if s.accountLoginAllowed("owner", netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Fatal("mapped address obtained another quota")
	}
	if !s.accountLoginAllowed("owner", netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("another source exhausted the owner's quota")
	}
}

func TestSourceQuotasFollowIPv6Networks(t *testing.T) {
	s := Service{clock: attemptClock{now: time.Now()}}
	// A client moving between addresses of one /64 stays one source, in either /65 half; the next /64 is another source.
	host := func(i int) netip.Addr {
		return netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2:%x::%x", (i%2)<<15|i, i+1))
	}
	neighbor := netip.MustParseAddr("2001:db8:1:3::1")
	for i := range accountAttempts {
		if !s.accountLoginAllowed("owner", host(i)) {
			t.Fatalf("registered account quota exhausted at %d", i)
		}
	}
	if s.accountLoginAllowed("owner", host(accountAttempts)) || !s.accountLoginAllowed("owner", neighbor) {
		t.Fatal("registered account quota does not follow the /64")
	}
	for i := range sourceAttempts {
		if !s.loginAllowed(fmt.Sprint(i), host(i)) {
			t.Fatalf("anonymous source quota exhausted at %d", i)
		}
	}
	if s.loginAllowed("next", host(sourceAttempts)) || !s.loginAllowed("next", neighbor) {
		t.Fatal("anonymous source quota does not follow the /64")
	}
	// A mapped address is its IPv4 address, and each IPv4 address is its own source.
	for range accountAttempts {
		if !s.accountLoginAllowed("owner", netip.MustParseAddr("::ffff:192.0.2.3")) {
			t.Fatal("registered account quota exhausted early for a mapped address")
		}
	}
	if s.accountLoginAllowed("owner", netip.MustParseAddr("192.0.2.3")) ||
		!s.accountLoginAllowed("owner", netip.MustParseAddr("::ffff:192.0.2.4")) {
		t.Fatal("a mapped address is not keyed by its IPv4 address")
	}
}

func TestSourceKeyNetworks(t *testing.T) {
	for _, pair := range []struct {
		a, b string
		same bool
	}{
		{"2001:db8:1:2::1", "2001:db8:1:2:8000::1", true}, // the two /65 halves of one /64
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		{"fe80::1%eth0", "fe80::2%eth1", true}, // a zone does not split a link-local /64
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "192.0.2.2", false},
	} {
		a, b := sourceKey(netip.MustParseAddr(pair.a)), sourceKey(netip.MustParseAddr(pair.b))
		if bytes.Equal(a, b) != pair.same {
			t.Errorf("source keys %s for %s and %s for %s, want same = %t", a, pair.a, b, pair.b, pair.same)
		}
	}
}

func TestAttemptKeyLimitAndExpiry(t *testing.T) {
	var budget attempts
	now := attemptClock{now: time.Now()}
	later := attemptClock{now: now.now.Add(attemptWindow)}
	rule := func(i int) attemptRule {
		return attemptRule{key: work.Digest{byte(i), byte(i >> 8)}, limit: 1}
	}
	for i := range maxAttemptKeys {
		if !budget.allow(now.Now, rule(i)) {
			t.Fatalf("key %d denied before capacity", i)
		}
	}
	if budget.allow(now.Now, rule(maxAttemptKeys)) || len(budget.hits) != maxAttemptKeys {
		t.Fatal("limiter admitted a new key beyond capacity")
	}
	if !budget.allow(later.Now, rule(maxAttemptKeys)) || len(budget.hits) != 1 {
		t.Fatal("expired keys still occupy the limiter")
	}
}

// Attempts can reach a table out of time order, for example when the clock steps back. Expiry and the sweep still
// count exactly the attempts inside the window, and the table reads the clock only while it holds its lock.
func TestAttemptWindowIgnoresRecordingOrder(t *testing.T) {
	start := time.Now()
	clock := func(table *attempts, offset time.Duration) func() time.Time {
		return func() time.Time {
			if table.mu.TryLock() {
				table.mu.Unlock()
				t.Error("the table read the clock without holding its lock")
			}
			return start.Add(offset)
		}
	}
	key := attemptRule{key: work.Digest{1}, limit: 2}

	// An attempt that left the window stops counting, though a later attempt was recorded before it.
	var expiry attempts
	if !expiry.allow(clock(&expiry, 30*time.Second), key) || !expiry.allow(clock(&expiry, 0), key) {
		t.Fatal("attempts below the limit were refused")
	}
	if !expiry.allow(clock(&expiry, attemptWindow), key) {
		t.Fatal("an attempt that left the window still counted")
	}
	if expiry.allow(clock(&expiry, attemptWindow), key) {
		t.Fatal("an attempt inside the window stopped counting")
	}

	// The sweep keeps a key whose latest attempt is inside the window, though an older attempt was recorded after it.
	var sweep attempts
	sweep.allow(clock(&sweep, 0), attemptRule{key: work.Digest{2}, limit: 1}) // the next sweep runs one window later
	if !sweep.allow(clock(&sweep, 40*time.Second), key) || !sweep.allow(clock(&sweep, time.Second), key) {
		t.Fatal("attempts below the limit were refused")
	}
	if !sweep.allow(clock(&sweep, attemptWindow+5*time.Second), key) {
		t.Fatal("an attempt that left the window still counted")
	}
	if sweep.allow(clock(&sweep, attemptWindow+5*time.Second), key) {
		t.Fatal("the sweep dropped an attempt inside the window")
	}
}

func TestFullAccountTableStillChecksKnownAccounts(t *testing.T) {
	password := secretvalue.New([]byte("owner password while the table is full"))
	t.Cleanup(password.Destroy)
	phc, err := passwordHash(password)
	if err != nil {
		t.Fatal(err)
	}
	s := Service{store: passwordTestStore{phc: phc}, installation: work.ID{1}, clock: attemptClock{now: time.Now()},
		loginWork: make(chan struct{}, 1), accountWork: make(chan struct{}, 1)}
	flood := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }
	// Each new source adds two keys, so this flood fills the registered account table.
	for i := range maxAttemptKeys / 2 {
		if !s.accountLoginAllowed("owner", flood(i)) {
			t.Fatalf("source %d refused before the table was full", i)
		}
	}
	// The owner still checks a password from a new source, and the table does not grow.
	user, err := s.authenticatePassword(t.Context(), "owner", password, netip.MustParseAddr("192.0.2.1"))
	if err != nil || user.ID != (model.SubjectID{1}) {
		t.Fatalf("owner could not log in from a new source while the table was full: %v", err)
	}
	if len(s.accountAttempts.hits) != maxAttemptKeys {
		t.Fatalf("full table grew to %d keys", len(s.accountAttempts.hits))
	}
	// Keys the table already holds keep counting, so a known source still reaches its quota.
	for i := 1; i < sourceAttempts; i++ {
		if !s.accountLoginAllowed(fmt.Sprint("account-", i), flood(0)) {
			t.Fatalf("known source refused at attempt %d", i)
		}
	}
	if s.accountLoginAllowed("another", flood(0)) || len(s.accountAttempts.hits) != maxAttemptKeys {
		t.Fatal("a full table stopped counting a source it holds")
	}
}

func TestPasswordWorkWaitsForCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slots := make(chan struct{}, 1)
		slots <- struct{}{}
		result := make(chan error, 1)
		go func() { result <- withPassword(t.Context(), slots, func() error { return nil }) }()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("password work returned before a slot was available: %v", err)
		default:
		}
		<-slots
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

// passwordTestStore knows one account, "owner", whose password hash is phc.
type passwordTestStore struct {
	Store
	phc string
}

func (s passwordTestStore) InIdentityTx(ctx context.Context, _ work.ID, fn func(context.Context, Rows) error) error {
	return fn(ctx, passwordTestRows{phc: s.phc})
}

type passwordTestRows struct {
	Rows
	phc string
}

func (r passwordTestRows) UserByName(_ context.Context, name string) (User, error) {
	if name == "owner" {
		return User{ID: model.SubjectID{1}, PasswordPHC: r.phc}, nil
	}
	return User{}, nil
}

func (passwordTestRows) AppendIdentityEvent(context.Context, audit.IdentityEvent) error { return nil }

func TestThrottledLoginDenialHasUniformDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := Service{store: passwordTestStore{}, installation: work.ID{1}, clock: attemptClock{now: time.Now()},
			loginWork: make(chan struct{}, 1), accountWork: make(chan struct{}, 1)}
		source := netip.MustParseAddr("192.0.2.1")
		for i := range sourceAttempts {
			if !s.loginAllowed(fmt.Sprint(i), source) {
				t.Fatal("anonymous source quota exhausted early")
			}
		}
		// Every throttled denial is released after exactly one second, whether or not the account exists.
		for _, account := range []string{"owner", "unknown"} {
			start := time.Now()
			_, err := s.authenticatePassword(t.Context(), account, secretvalue.Value{}, source)
			if elapsed := time.Since(start); !errors.Is(err, errcode.AUTH004) || elapsed != time.Second {
				t.Fatalf("%s: denial = %v after %v", account, err, elapsed)
			}
		}
	})
}

func TestRegisteredPasswordWorkHasReservedCapacity(t *testing.T) {
	password := secretvalue.New([]byte("owner password for reserved capacity"))
	t.Cleanup(password.Destroy)
	phc, err := passwordHash(password)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		// Timers created by the production work area belong to the real clock.
		// Give this fake-clock test its own work area for the password check.
		previous := passwordArea
		passwordArea = &workArea{idle: passwordIdle, release: func() {}}
		t.Cleanup(func() {
			if passwordArea.timer != nil {
				passwordArea.timer.Stop()
			}
			passwordArea = previous
		})
		s := Service{store: passwordTestStore{phc: phc}, installation: work.ID{1}, clock: attemptClock{now: time.Now()},
			loginWork: make(chan struct{}, 1), accountWork: make(chan struct{}, 1)}
		s.loginWork <- struct{}{}
		ctx, cancel := context.WithTimeout(ports.WithRequestID(t.Context(), model.RequestID{1}), time.Second)
		defer cancel()
		_, err := s.authenticatePassword(ctx, "owner", secretvalue.Value{}, netip.Addr{})
		if !errors.Is(err, errcode.AUTH001) {
			t.Fatalf("known account could not check its password: %v", err)
		}
		// Behind a throttled source the owner's password is still checked on the reserved capacity.
		source := netip.MustParseAddr("192.0.2.1")
		for i := range sourceAttempts {
			s.loginAllowed(fmt.Sprint(i), source)
		}
		if user, err := s.authenticatePassword(ctx, "owner", password, source); err != nil || user.ID != (model.SubjectID{1}) {
			t.Fatalf("known account behind a throttled source could not log in: %v", err)
		}
	})
}

func TestUnknownAccountsLeaveReservedCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := Service{store: passwordTestStore{}, installation: work.ID{1}, clock: attemptClock{now: time.Now()},
			loginWork: make(chan struct{}, 1), accountWork: make(chan struct{}, 1)}
		s.accountWork <- struct{}{}
		ctx, cancel := context.WithTimeout(ports.WithRequestID(t.Context(), model.RequestID{1}), time.Second)
		defer cancel()
		if _, err := s.authenticatePassword(ctx, "unknown", secretvalue.Value{}, netip.Addr{}); !errors.Is(err, errcode.AUTH001) {
			t.Fatalf("unknown account waited for the reserved capacity: %v", err)
		}
	})
}
