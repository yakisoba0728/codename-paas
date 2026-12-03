//go:build integration && linux && cpperformance

package postgres_test

import (
	"context"
	"net/http"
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

type cpAudit struct {
	mu     sync.Mutex
	events []cpEvent
}

func (a *cpAudit) record(kind cpActivity, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, cpEvent{kind, at})
}

func (a *cpAudit) violations(windows ...cpWindow) []cpEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var violations []cpEvent
	for _, event := range a.events {
		for _, window := range windows {
			if !event.At.Before(window.begin) && !event.At.After(window.end) {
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
	transport.audit.record(cpRequest, time.Now())
	return transport.RoundTripper.RoundTrip(req)
}

func (transport cpAuditedTransport) CloseIdleConnections() {
	if closer, ok := transport.RoundTripper.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
