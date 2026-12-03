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
	closesAt time.Time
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
	duration, limit := anonymousAuditWindow, maxAuditSummaries
	if key.credential != (work.ID{}) {
		duration, limit = revokedAuditWindow, maxAuditSummaries-anonymousAuditReserve
		key.listener = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	window := s.active[key]
	if window != nil && !now.Before(window.closesAt) {
		s.ready = append(s.ready, window.AuthenticationSummary)
		delete(s.active, key)
		window = nil
	}
	if window == nil {
		if len(s.active)+len(s.ready) >= limit {
			s.dropped.Add(1)
			return
		}
		window = &authenticationWindow{
			AuthenticationSummary: ports.AuthenticationSummary{
				RequestID: request, Organization: key.org, OpenedAt: now,
				Listener: key.listener, Reason: key.reason, Credential: key.credential,
			},
			closesAt: now.Add(duration),
		}
		s.active[key] = window
	}
	window.Count++
	if key.credential == (work.ID{}) && source.IsValid() && len(window.Sources) < 5 && !slices.Contains(window.Sources, source) {
		window.Sources = append(window.Sources, source)
	}
}

func (s *authenticationSummaries) take(now time.Time, drain bool) []ports.AuthenticationSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, window := range s.active {
		if drain || !now.Before(window.closesAt) {
			s.ready = append(s.ready, window.AuthenticationSummary)
			delete(s.active, key)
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
