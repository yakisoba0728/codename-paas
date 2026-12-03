package identity

import (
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

func TestAttemptKeyLimitAndExpiry(t *testing.T) {
	var budget attempts
	now := time.Now()
	rule := func(i int) attemptRule {
		return attemptRule{key: work.Digest{byte(i), byte(i >> 8)}, limit: 1}
	}
	for i := range maxAttemptKeys {
		if !budget.allow(now, rule(i)) {
			t.Fatalf("key %d denied before capacity", i)
		}
	}
	if budget.allow(now, rule(maxAttemptKeys)) || len(budget.hits) != maxAttemptKeys {
		t.Fatal("limiter admitted a new key beyond capacity")
	}
	if !budget.allow(now.Add(attemptWindow), rule(maxAttemptKeys)) || len(budget.hits) != 1 {
		t.Fatal("expired keys still occupy the limiter")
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
		for _, account := range []string{"owner", "unknown"} {
			start := time.Now()
			_, err := s.authenticatePassword(t.Context(), account, secretvalue.Value{}, source)
			if elapsed := time.Since(start); !errors.Is(err, errcode.AUTH004) || elapsed != throttledLoginDelay {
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
