package rest

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	anonymousAuditWindow  = time.Minute
	credentialAuditWindow = 10 * time.Minute
	maxAuditSummaries     = 4096
	anonymousAuditReserve = 16
	auditSummaryBatchSize = 128
)

type authenticationSummaryKey struct {
	listener, reason string
	credential, org  work.ID
}

type authenticationWindow struct {
	ports.AuthenticationSummary
	closesAt     time.Time
	firstPending bool
}

type authenticationSummaries struct {
	sink     ports.RequestAuditor
	mu       sync.Mutex
	active   map[authenticationSummaryKey]*authenticationWindow
	ready    []ports.AuthenticationSummary
	dropped  atomic.Uint64
	reported uint64
}

func newAuthenticationSummaries(sink ports.RequestAuditor) *authenticationSummaries {
	return &authenticationSummaries{sink: sink, active: make(map[authenticationSummaryKey]*authenticationWindow)}
}

func (s *authenticationSummaries) add(now time.Time, request ports.RequestID, key authenticationSummaryKey, source netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	window := s.currentWindow(key, now)
	if window == nil {
		if len(s.active)+len(s.ready) >= maxAuditSummaries {
			s.dropped.Add(1)
			return
		}
		window = &authenticationWindow{
			AuthenticationSummary: ports.AuthenticationSummary{
				RequestID: request, OpenedAt: now, Listener: key.listener, Reason: key.reason,
			},
			closesAt: now.Add(anonymousAuditWindow),
		}
		s.active[key] = window
	}
	window.Count++
	if source.IsValid() && len(window.Sources) < 5 && !slices.Contains(window.Sources, source) {
		window.Sources = append(window.Sources, source)
	}
}

func (s *authenticationSummaries) recordCredentialFailure(ctx context.Context, now time.Time, request ports.RequestID,
	key authenticationSummaryKey, subject ports.SubjectID) {
	reason := key.reason
	key.reason = ""
	s.mu.Lock()
	if window := s.currentWindow(key, now); window != nil {
		if window.Count == 0 {
			window.RequestID = request
		}
		window.Count++
		s.mu.Unlock()
		return
	}
	if len(s.active)+len(s.ready) >= maxAuditSummaries-anonymousAuditReserve {
		s.dropped.Add(1)
		s.mu.Unlock()
		return
	}
	first := ports.AuthenticationSummary{
		RequestID: request, Organization: key.org, Credential: key.credential,
		Subject: subject, Reason: reason, OpenedAt: now, Count: 1,
	}
	window := &authenticationWindow{
		AuthenticationSummary: first, closesAt: now.Add(credentialAuditWindow), firstPending: true,
	}
	window.Count = 0
	s.active[key] = window
	s.mu.Unlock()

	if err := s.sink.AppendAuthenticationSummaries(ctx, []ports.AuthenticationSummary{first}); err != nil {
		total := s.dropped.Add(1)
		slog.WarnContext(ctx, "first authentication failure audit could not be written",
			"codename_authentication_audit_dropped_total", total, "error", err)
	}
	s.mu.Lock()
	window.firstPending = false
	s.mu.Unlock()
}

func (s *authenticationSummaries) currentWindow(key authenticationSummaryKey, now time.Time) *authenticationWindow {
	window := s.active[key]
	if window != nil && !window.firstPending && !now.Before(window.closesAt) {
		s.closeWindow(key, window)
		return nil
	}
	return window
}

func (s *authenticationSummaries) closeWindow(key authenticationSummaryKey, window *authenticationWindow) {
	if window.Count != 0 {
		s.ready = append(s.ready, window.AuthenticationSummary)
	}
	delete(s.active, key)
}

func (s *authenticationSummaries) take(now time.Time, drain bool) []ports.AuthenticationSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, window := range s.active {
		if !window.firstPending && (drain || !now.Before(window.closesAt)) {
			s.closeWindow(key, window)
		}
	}
	batch := s.ready
	s.ready = nil
	return batch
}

func (s *authenticationSummaries) flush(ctx context.Context, now time.Time, drain bool) (result error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for batch := range slices.Chunk(s.take(now, drain), auditSummaryBatchSize) {
		if err := s.sink.AppendAuthenticationSummaries(ctx, batch); err != nil {
			for _, entry := range batch {
				s.dropped.Add(entry.Count)
			}
			slog.WarnContext(ctx, "authentication audit summaries could not be written", "error", err)
			result = errors.Join(result, err)
		}
	}
	if total := s.dropped.Load(); total != s.reported {
		slog.WarnContext(ctx, "authentication audit events dropped",
			"codename_authentication_audit_dropped_total", total, "dropped", total-s.reported)
		s.reported = total
	}
	return result
}

func (s *authenticationSummaries) start(ctx context.Context) (func(bool) error, error) {
	runID, err := (id.Random{}).New()
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.sink.StartAuthenticationSummaryRun(startup, runID, time.Now().UTC().Truncate(time.Microsecond)); err != nil {
		return nil, err
	}

	run, stop := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.run(run)
	}()
	return func(graceful bool) error {
		stop()
		<-done
		if !graceful {
			return nil
		}
		shutdown := context.WithoutCancel(ctx)
		if err := s.flush(shutdown, time.Now(), true); err != nil {
			return err
		}
		finish, cancel := context.WithTimeout(shutdown, 2*time.Second)
		defer cancel()
		return s.sink.EndAuthenticationSummaryRun(finish, runID)
	}, nil
}

func (s *authenticationSummaries) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			_ = s.flush(context.WithoutCancel(ctx), now, false)
		}
	}
}
