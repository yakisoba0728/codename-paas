package identity

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	attemptWindow   = time.Minute
	accountAttempts = 8
	sourceAttempts  = 32
	globalAttempts  = 120
	maxAttemptKeys  = 4096
)

type attempts struct {
	mu      sync.Mutex
	sweepAt time.Time
	hits    map[work.Digest][]time.Time // each key's attempts, oldest first
}

type attemptRule struct {
	key   work.Digest
	limit int
}

// admission is the outcome of checking one attempt against a limiter table.
type admission uint8

const (
	admitted admission = iota // recorded under every key
	limited                   // a key already holds its limit; nothing was recorded
	full                      // every rule had room, but the table cannot take a new key
)

// allow records the attempt when every rule has room and the table can hold its keys.
func (a *attempts) allow(clock func() time.Time, rules ...attemptRule) bool {
	return a.admit(clock, false, rules...) == admitted
}

// admit checks the rules and records the attempt. If the table cannot take a new key and partial is set, the attempt
// still counts under the keys the table already holds.
func (a *attempts) admit(clock func() time.Time, partial bool, rules ...attemptRule) admission {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Reading the time under the lock records concurrent attempts in time order.
	now := clock()
	cutoff := now.Add(-attemptWindow)
	a.sweep(now, cutoff)
	newKeys := 0
	for _, rule := range rules {
		hits, exists := a.recent(rule.key, cutoff)
		if !exists {
			newKeys++
		}
		if len(hits) >= rule.limit {
			return limited
		}
	}
	if len(a.hits)+newKeys > maxAttemptKeys {
		if partial {
			a.record(now, rules, false)
		}
		return full
	}
	a.record(now, rules, true)
	return admitted
}

// sweep drops the keys whose latest attempt has left the window, at most once per window.
func (a *attempts) sweep(now, cutoff time.Time) {
	if now.Before(a.sweepAt) {
		return
	}
	for key, hits := range a.hits {
		if len(hits) == 0 || !hits[len(hits)-1].After(cutoff) {
			delete(a.hits, key)
		}
	}
	a.sweepAt = now.Add(attemptWindow)
}

// recent drops the attempts under key that have left the window and returns the rest, reporting whether the table
// holds key at all.
func (a *attempts) recent(key work.Digest, cutoff time.Time) ([]time.Time, bool) {
	hits, exists := a.hits[key]
	expired := 0
	for expired < len(hits) && !hits[expired].After(cutoff) {
		expired++
	}
	if expired > 0 {
		hits = hits[:copy(hits, hits[expired:])]
		a.hits[key] = hits
	}
	return hits, exists
}

// record adds the attempt under the rules' keys, or only under the keys the table already holds when create is unset.
// An attempt that arrives out of time order is inserted in place, so recent and sweep stay exact.
func (a *attempts) record(now time.Time, rules []attemptRule, create bool) {
	if a.hits == nil {
		a.hits = make(map[work.Digest][]time.Time)
	}
	for _, rule := range rules {
		hits, ok := a.hits[rule.key]
		if !ok && !create {
			continue
		}
		at := len(hits)
		for at > 0 && hits[at-1].After(now) {
			at--
		}
		a.hits[rule.key] = slices.Insert(hits, at, now)
	}
}

func (s *Service) LoginRateLimitEnabled() bool {
	return s.loginWork != nil && s.accountWork != nil && s.passwordWork != nil
}

// sourceKey names the network a login comes from: the IPv4 address, or the /64 prefix of an IPv6 address, since one
// IPv6 host usually controls a whole /64. An IPv4-mapped IPv6 address counts as its IPv4 address.
func sourceKey(source netip.Addr) []byte {
	source = source.Unmap()
	if source.Is6() {
		return []byte(netip.PrefixFrom(source, 64).Masked().String())
	}
	return []byte(source.String())
}

func (s *Service) loginAllowed(account string, source netip.Addr) bool {
	return s.loginAttempts.allow(s.clock.Now,
		attemptRule{s.mac("attempt-login-account", []byte(account)), accountAttempts},
		attemptRule{s.mac("attempt-login-source", sourceKey(source)), sourceAttempts},
		attemptRule{s.mac("attempt-login-global", nil), globalAttempts},
	)
}

// accountLoginAllowed reports whether a known account may check a password from source. A full table does not refuse
// the check, or a flood of new sources would lock the owner out; the reserved password slot still bounds guessing.
func (s *Service) accountLoginAllowed(account string, source netip.Addr) bool {
	peer := sourceKey(source)
	return s.accountAttempts.admit(s.clock.Now, true,
		attemptRule{s.mac("attempt-account-peer", []byte(account), peer), accountAttempts},
		attemptRule{s.mac("attempt-account-source", peer), sourceAttempts},
	) != limited
}

func (s *Service) allowSubject(budget *attempts, key []byte) bool {
	return budget.allow(s.clock.Now, attemptRule{s.mac("attempt-subject", key), accountAttempts})
}

// Sample one rejected attempt per action in each rolling window, across all clients.
func (s *Service) sampleThrottle(ctx context.Context, action model.Action, subject model.SubjectID, denial error) error {
	if s.throttleAudit.allow(s.clock.Now, attemptRule{s.mac("attempt-audit", []byte(action)), 1}) {
		_ = s.reject(ctx, action, subject, denial)
	}
	return denial
}

func withPassword(ctx context.Context, slots chan struct{}, fn func() error) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
		if err := ctx.Err(); err != nil {
			return errcode.New(errcode.PLATFORM002, err)
		}
		return fn()
	case <-ctx.Done():
		return errcode.New(errcode.PLATFORM002, ctx.Err())
	}
}
