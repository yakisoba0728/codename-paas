package identity

import (
	"context"
	"net/netip"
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
	hits    map[work.Digest][]time.Time
}

type attemptRule struct {
	key   work.Digest
	limit int
}

func (a *attempts) allow(now time.Time, rules ...attemptRule) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	cutoff := now.Add(-attemptWindow)
	if !now.Before(a.sweepAt) {
		for key, hits := range a.hits {
			if len(hits) == 0 || !hits[len(hits)-1].After(cutoff) {
				delete(a.hits, key)
			}
		}
		a.sweepAt = now.Add(attemptWindow)
	}
	if a.hits == nil {
		a.hits = make(map[work.Digest][]time.Time)
	}
	newKeys := 0
	for _, rule := range rules {
		hits, exists := a.hits[rule.key]
		if !exists {
			newKeys++
		}
		expired := 0
		for expired < len(hits) && !hits[expired].After(cutoff) {
			expired++
		}
		if expired > 0 {
			hits = hits[:copy(hits, hits[expired:])]
			a.hits[rule.key] = hits
		}
		if len(hits) >= rule.limit {
			return false
		}
	}
	if len(a.hits)+newKeys > maxAttemptKeys {
		return false
	}
	for _, rule := range rules {
		a.hits[rule.key] = append(a.hits[rule.key], now)
	}
	return true
}

func (s *Service) LoginRateLimitEnabled() bool {
	return s.loginWork != nil && s.accountWork != nil && s.passwordWork != nil
}

func (s *Service) loginAllowed(account string, source netip.Addr) bool {
	return s.loginAttempts.allow(s.clock.Now(),
		attemptRule{s.mac("attempt-login-account", []byte(account)), accountAttempts},
		attemptRule{s.mac("attempt-login-source", []byte(source.Unmap().WithZone("").String())), sourceAttempts},
		attemptRule{s.mac("attempt-login-global", nil), globalAttempts},
	)
}

func (s *Service) accountLoginAllowed(account string, source netip.Addr) bool {
	peer := []byte(source.Unmap().WithZone("").String())
	return s.accountAttempts.allow(s.clock.Now(),
		attemptRule{s.mac("attempt-account-peer", []byte(account), peer), accountAttempts},
		attemptRule{s.mac("attempt-account-source", peer), sourceAttempts},
	)
}

func (s *Service) allowSubject(budget *attempts, key []byte) bool {
	return budget.allow(s.clock.Now(), attemptRule{s.mac("attempt-subject", key), accountAttempts})
}

// Sample one rejected attempt per action in each rolling window, across all clients.
func (s *Service) sampleThrottle(ctx context.Context, action model.Action, subject model.SubjectID, denial error) error {
	if s.throttleAudit.allow(s.clock.Now(), attemptRule{s.mac("attempt-audit", []byte(action)), 1}) {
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
