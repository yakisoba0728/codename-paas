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
	ports.RequestAuditor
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

func (s *summaryAuditSink) StartAuthenticationSummaryRun(ctx context.Context, _ work.ID, _ time.Time) error {
	if s.err != nil {
		return s.err
	}
	return ctx.Err()
}

func flushAuthenticationSummaries(t *testing.T, summaries *authenticationSummaries, at time.Time, drain bool) {
	t.Helper()
	if err := summaries.flush(t.Context(), at, drain); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticationSummaryWindows(t *testing.T) {
	start := time.Unix(10000, 0)
	key := authenticationSummaryKey{listener: "management", reason: "missing"}
	store := &summaryAuditSink{}
	summaries := newAuthenticationSummaries(store)
	summaries.add(start, ports.RequestID{1}, key, netip.Addr{})
	flushAuthenticationSummaries(t, summaries, start.Add(30*time.Second), false)
	if len(store.batches) != 0 {
		t.Fatal("summary flushed before its window ended")
	}
	summaries.add(start.Add(30*time.Second), ports.RequestID{2}, key, netip.Addr{})
	summaries.add(start.Add(time.Minute), ports.RequestID{3}, key, netip.Addr{})
	flushAuthenticationSummaries(t, summaries, start.Add(time.Minute), false)
	flushAuthenticationSummaries(t, summaries, start.Add(time.Minute), true)
	if len(store.batches) != 2 || len(store.batches[0]) != 1 || len(store.batches[1]) != 1 {
		t.Fatalf("unexpected summary batches: %+v", store.batches)
	}
	if got := store.batches[0][0]; got.Count != 2 || got.RequestID != (ports.RequestID{1}) {
		t.Fatalf("first window: %+v", got)
	}
	if got := store.batches[1][0]; got.Count != 1 || got.RequestID != (ports.RequestID{3}) {
		t.Fatalf("second window: %+v", got)
	}
}

func TestRevokedAuthenticationSummaryWindows(t *testing.T) {
	start := time.Unix(10000, 0)
	for _, org := range []work.ID{{}, {3}} {
		key := authenticationSummaryKey{reason: "revoked", credential: work.ID{1}, org: org}
		subject := ports.SubjectID{2}
		store := &summaryAuditSink{}
		summaries := newAuthenticationSummaries(store)
		record := func(at time.Time, request ports.RequestID) {
			t.Helper()
			summaries.recordCredentialFailure(t.Context(), at, request, key, subject)
		}
		record(start, ports.RequestID{1})
		if len(store.batches) != 1 || store.batches[0][0].Count != 1 || store.batches[0][0].Subject != subject {
			t.Fatalf("first event was not written synchronously: %+v", store.batches)
		}
		record(start.Add(4*time.Minute), ports.RequestID{2})
		key.reason = "inactive"
		record(start.Add(5*time.Minute), ports.RequestID{3})
		flushAuthenticationSummaries(t, summaries, start.Add(6*time.Minute), false)
		if len(store.batches) != 1 {
			t.Fatal("summary flushed before its window ended")
		}
		record(start.Add(10*time.Minute), ports.RequestID{4})
		flushAuthenticationSummaries(t, summaries, start.Add(10*time.Minute), true)
		if len(store.batches) != 3 || len(store.batches[2]) != 1 {
			t.Fatalf("unexpected summary batches: %+v", store.batches)
		}
		if got := store.batches[2][0]; got.Count != 2 || got.RequestID != (ports.RequestID{2}) || got.Organization != org {
			t.Fatalf("first window remainder: %+v", got)
		}
	}
}

func TestRevokedAuthenticationFirstWriteFailure(t *testing.T) {
	store := &summaryAuditSink{err: errors.New("audit unavailable")}
	summaries := newAuthenticationSummaries(store)
	start := time.Unix(10000, 0)
	key := authenticationSummaryKey{reason: "revoked", credential: work.ID{1}}
	summaries.recordCredentialFailure(t.Context(), start, ports.RequestID{1}, key, ports.SubjectID{2})
	if got := summaries.dropped.Load(); got != 1 {
		t.Fatalf("first write failures counted: %d", got)
	}
	store.err = nil
	summaries.recordCredentialFailure(t.Context(), start, ports.RequestID{2}, key, ports.SubjectID{2})
	if len(store.batches) != 1 {
		t.Fatal("a second request attempted the synchronous write again")
	}
	if err := summaries.flush(t.Context(), start, true); err != nil {
		t.Fatal(err)
	}
	if len(store.batches) != 2 || store.batches[1][0].RequestID != (ports.RequestID{2}) {
		t.Fatalf("second event was not summarized: %+v", store.batches)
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
	flushAuthenticationSummaries(t, summaries, start.Add(time.Minute), false)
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
	store := &summaryAuditSink{}
	summaries := newAuthenticationSummaries(store)
	const limit = maxAuditSummaries - anonymousAuditReserve
	for n := range limit {
		key := authenticationSummaryKey{reason: "revoked", credential: work.ID{byte(n & 255), byte(n >> 8), 1}}
		summaries.recordCredentialFailure(t.Context(), start, ports.RequestID{1}, key, ports.SubjectID{2})
	}
	if got := len(summaries.active); got != limit || len(store.batches) != limit {
		t.Fatalf("unexpected active windows or first writes: %d / %d", got, len(store.batches))
	}
	t.Run("RepeatedOverflow", func(t *testing.T) {
		key := authenticationSummaryKey{reason: "revoked", credential: work.ID{1, 0, 2}}
		for range 100 {
			summaries.recordCredentialFailure(t.Context(), start, ports.RequestID{2}, key, ports.SubjectID{2})
		}
		if writes, dropped := len(store.batches)-limit, summaries.dropped.Load(); writes != 0 || dropped != 100 {
			t.Fatalf("overflow credential triggered %d writes and %d dropped events", writes, dropped)
		}
	})
	store.err = errors.New("audit unavailable")
	summaries.add(start, ports.RequestID{2}, authenticationSummaryKey{listener: "management", reason: "missing"}, netip.Addr{})
	if err := summaries.flush(t.Context(), start.Add(time.Minute), false); !errors.Is(err, store.err) {
		t.Fatalf("flush error: %v", err)
	}
	if got := summaries.reported; got != 101 {
		t.Fatalf("lost events reported: %d", got)
	}
}

func TestServeStoppedBeforeAuthenticationSummaryRun(t *testing.T) {
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	routers := &Routers{authenticationSummaries: newAuthenticationSummaries(&summaryAuditSink{})}
	if err := routers.Serve(stopped, nil, nil, nil); err != nil {
		t.Fatalf("a stop before the summary run is recorded failed the role: %v", err)
	}
	unavailable := errors.New("audit unavailable")
	routers.authenticationSummaries = newAuthenticationSummaries(&summaryAuditSink{err: unavailable})
	if err := routers.Serve(t.Context(), nil, nil, nil); !errors.Is(err, unavailable) {
		t.Fatalf("a summary run that cannot be recorded did not fail the role: %v", err)
	}
}
