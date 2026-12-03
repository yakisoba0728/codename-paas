package rest

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type summaryAuditSink struct {
	batches [][]ports.AuthenticationSummary
	err     error
}

func (s *summaryAuditSink) AppendRequestAudit(context.Context, ports.RequestAudit) error {
	return errors.New("unexpected synchronous audit")
}

func (s *summaryAuditSink) AppendAuthenticationSummaries(_ context.Context, entries []ports.AuthenticationSummary) error {
	s.batches = append(s.batches, entries)
	return s.err
}

func TestAuthenticationSummaryWindows(t *testing.T) {
	start := time.Unix(10000, 0)
	for _, tc := range []struct {
		name   string
		key    authenticationSummaryKey
		middle time.Duration
		end    time.Duration
	}{
		{"anonymous", authenticationSummaryKey{listener: "management", reason: "missing"}, 30 * time.Second, time.Minute},
		{"session", authenticationSummaryKey{reason: "revoked", credential: work.ID{1}}, 5 * time.Minute, 10 * time.Minute},
		{"organization token", authenticationSummaryKey{reason: "revoked", credential: work.ID{2}, org: work.ID{3}}, 5 * time.Minute, 10 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &summaryAuditSink{}
			summaries := newAuthenticationSummaries(store)
			summaries.add(start, ports.RequestID{1}, tc.key, netip.Addr{})
			summaries.flush(t.Context(), start.Add(tc.middle), false)
			if len(store.batches) != 0 {
				t.Fatal("summary flushed before its window ended")
			}
			summaries.add(start.Add(tc.middle), ports.RequestID{2}, tc.key, netip.Addr{})
			summaries.add(start.Add(tc.end), ports.RequestID{3}, tc.key, netip.Addr{})
			summaries.flush(t.Context(), start.Add(tc.end), false)
			summaries.flush(t.Context(), start.Add(tc.end), true)
			if len(store.batches) != 2 || len(store.batches[0]) != 1 || len(store.batches[1]) != 1 {
				t.Fatalf("unexpected summary batches: %+v", store.batches)
			}
			if got := store.batches[0][0]; got.Count != 2 || got.RequestID != (ports.RequestID{1}) || got.Organization != tc.key.org {
				t.Fatalf("first window: %+v", got)
			}
			if got := store.batches[1][0]; got.Count != 1 || got.RequestID != (ports.RequestID{3}) {
				t.Fatalf("second window: %+v", got)
			}
		})
	}
}

func TestAuthenticationSummaryConcurrentSources(t *testing.T) {
	start := time.Unix(10000, 0)
	store := &summaryAuditSink{}
	summaries := newAuthenticationSummaries(store)
	key := authenticationSummaryKey{listener: "management", reason: "missing"}
	first := netip.MustParseAddr("127.0.0.1")
	var requests sync.WaitGroup
	for range 128 {
		requests.Go(func() { summaries.add(start, ports.RequestID{1}, key, first) })
	}
	requests.Wait()
	for last := byte(2); last <= 7; last++ {
		summaries.add(start, ports.RequestID{1}, key, netip.AddrFrom4([4]byte{127, 0, 0, last}))
	}
	// A different reason is written in the same batch.
	summaries.add(start, ports.RequestID{2}, authenticationSummaryKey{listener: "management", reason: "expired"}, first)
	summaries.flush(t.Context(), start.Add(time.Minute), false)
	if len(store.batches) != 1 || len(store.batches[0]) != 2 {
		t.Fatalf("unexpected summary batches: %+v", store.batches)
	}
	for _, entry := range store.batches[0] {
		if entry.Reason == "missing" {
			var want []netip.Addr
			for last := byte(1); last <= 5; last++ {
				want = append(want, netip.AddrFrom4([4]byte{127, 0, 0, last}))
			}
			if entry.Count != 134 || !reflect.DeepEqual(entry.Sources, want) {
				t.Fatalf("unexpected missing summary: %+v", entry)
			}
			return
		}
	}
	t.Fatal("missing credential summary was lost")
}

func TestAuthenticationSummaryLossCounter(t *testing.T) {
	start := time.Unix(10000, 0)
	store := &summaryAuditSink{err: errors.New("audit unavailable")}
	summaries := newAuthenticationSummaries(store)
	for n := range maxAuditSummaries {
		key := authenticationSummaryKey{reason: "revoked", credential: work.ID{byte(n & 255), byte(n >> 8), 1}}
		summaries.add(start, ports.RequestID{1}, key, netip.Addr{})
	}
	if got := summaries.dropped.Load(); got != anonymousAuditReserve {
		t.Fatalf("dropped at capacity: %d", got)
	}
	summaries.add(start, ports.RequestID{2}, authenticationSummaryKey{listener: "management", reason: "missing"}, netip.Addr{})
	if got := len(summaries.active); got != maxAuditSummaries-anonymousAuditReserve+1 {
		t.Fatalf("unexpected active windows: %d", got)
	}
	summaries.flush(t.Context(), start.Add(time.Minute), false)
	if got := summaries.reported; got != anonymousAuditReserve+1 {
		t.Fatalf("lost events reported: %d", got)
	}
}
