//go:build integration && linux && cpperformance

package postgres_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

type cpActivity string

const (
	cpRequest           cpActivity = "harness_request"
	cpConnection        cpActivity = "harness_connection"
	cpProfiler          cpActivity = "profiler"
	cpForcedGC          cpActivity = "harness_forced_gc"
	cpMemoryReturn      cpActivity = "harness_os_memory_return"
	cpTestHook          cpActivity = "test_hook"
	cpCadenceChange     cpActivity = "cadence_change"
	cpGOGCChange        cpActivity = "gogc_change"
	cpMemoryLimitChange cpActivity = "gomemlimit_change"
	cpSlotOverrun       cpActivity = "sample_outside_slot"
)

type cpEvent struct {
	Activity cpActivity `json:"activity"`
	At       time.Time  `json:"at"`
}

type cpWindow struct{ begin, end time.Time }

func (window cpWindow) contains(at time.Time) bool {
	return !at.Before(window.begin) && !at.After(window.end)
}

type cpAudit struct {
	mu     sync.Mutex
	events []cpEvent
}

func (a *cpAudit) record(kind cpActivity, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, cpEvent{kind, at})
}

// runControl is the harness boundary for actions that can disturb an idle
// sample, including hooks and any explicit GC or OS-memory-return operation.
func (a *cpAudit) runControl(activity cpActivity, run func()) {
	a.record(activity, time.Now())
	run()
}

func (a *cpAudit) violations(windows ...cpWindow) []cpEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var violations []cpEvent
	for _, event := range a.events {
		for _, window := range windows {
			if window.contains(event.At) {
				violations = append(violations, event)
				break
			}
		}
	}
	return violations
}

func (a *cpAudit) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	a.record(cpRequest, time.Now())
	return ctx
}

func (a *cpAudit) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (a *cpAudit) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	a.record(cpConnection, time.Now())
	return ctx
}

func (a *cpAudit) TraceConnectEnd(context.Context, pgx.TraceConnectEndData) {}

type cpAuditedTransport struct {
	http.RoundTripper
	audit *cpAudit
}

func (transport cpAuditedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	at := time.Now()
	transport.audit.record(cpRequest, at)
	if strings.HasPrefix(req.URL.Path, "/debug/pprof/") {
		transport.audit.record(cpProfiler, at)
		profile := strings.TrimPrefix(req.URL.Path, "/debug/pprof/")
		if profile == "heap" {
			if gc, _ := strconv.Atoi(req.URL.Query().Get("gc")); gc > 0 {
				transport.audit.record(cpForcedGC, at)
			}
		}
	}
	return transport.RoundTripper.RoundTrip(req)
}

func (transport cpAuditedTransport) CloseIdleConnections() {
	if closer, ok := transport.RoundTripper.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
