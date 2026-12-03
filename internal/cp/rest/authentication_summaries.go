package rest

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	anonymousAuditWindow  = time.Minute
	revokedAuditWindow    = 10 * time.Minute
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
	closesAt   time.Time
	firstWrite *authenticationWrite
}

type authenticationWrite struct {
	done chan struct{}
	err  error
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

func (s *authenticationSummaries) recordRevoked(ctx context.Context, now time.Time, request ports.RequestID,
	key authenticationSummaryKey, subject ports.SubjectID) error {
	s.mu.Lock()
	if window := s.currentWindow(key, now); window != nil {
		if window.Count == 0 {
			window.RequestID = request
		}
		window.Count++
		firstWrite := window.firstWrite
		s.mu.Unlock()
		return firstWrite.wait(ctx)
	}
	first := ports.AuthenticationSummary{
		RequestID: request, Organization: key.org, Credential: key.credential,
		Subject: subject, Reason: key.reason, OpenedAt: now, Count: 1,
	}
	if len(s.active)+len(s.ready) >= maxAuditSummaries-anonymousAuditReserve {
		s.mu.Unlock()
		return s.sink.AppendAuthenticationSummaries(ctx, []ports.AuthenticationSummary{first})
	}
	firstWrite := &authenticationWrite{done: make(chan struct{})}
	window := &authenticationWindow{
		AuthenticationSummary: first, closesAt: now.Add(revokedAuditWindow), firstWrite: firstWrite,
	}
	window.Count = 0
	s.active[key] = window
	s.mu.Unlock()

	err := s.sink.AppendAuthenticationSummaries(ctx, []ports.AuthenticationSummary{first})
	s.mu.Lock()
	if err != nil {
		delete(s.active, key)
	}
	window.firstWrite = nil
	firstWrite.err = err
	close(firstWrite.done)
	s.mu.Unlock()
	return err
}

func (w *authenticationWrite) wait(ctx context.Context) error {
	if w == nil {
		return nil
	}
	select {
	case <-w.done:
		return w.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *authenticationSummaries) currentWindow(key authenticationSummaryKey, now time.Time) *authenticationWindow {
	window := s.active[key]
	if window != nil && window.firstWrite == nil && !now.Before(window.closesAt) {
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
		if window.firstWrite == nil && (drain || !now.Before(window.closesAt)) {
			s.closeWindow(key, window)
		}
	}
	batch := s.ready
	s.ready = nil
	return batch
}

func (s *authenticationSummaries) flush(ctx context.Context, now time.Time, drain bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for batch := range slices.Chunk(s.take(now, drain), auditSummaryBatchSize) {
		if err := s.sink.AppendAuthenticationSummaries(ctx, batch); err != nil {
			for _, entry := range batch {
				s.dropped.Add(entry.Count)
			}
			slog.ErrorContext(ctx, "authentication audit summaries could not be written", "error", err)
		}
	}
	if total := s.dropped.Load(); total != s.reported {
		slog.WarnContext(ctx, "authentication audit events dropped",
			"codename_authentication_audit_dropped_total", total, "dropped", total-s.reported)
		s.reported = total
	}
}

func (s *authenticationSummaries) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.flush(context.WithoutCancel(ctx), time.Now(), true)
			return
		case now := <-ticker.C:
			s.flush(context.WithoutCancel(ctx), now, false)
		}
	}
}
