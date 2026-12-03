package observability_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	obs "github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

var now = time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)

type history struct {
	bounds obs.Bounds
	next   func(context.Context, obs.Filter, uint64, uint64) (obs.Item, error)
	items  []obs.Item
}

func (s *history) Bounds(context.Context, obs.Filter) (obs.Bounds, error) { return s.bounds, nil }

func (s *history) Next(ctx context.Context, filter obs.Filter, after, through uint64) (obs.Item, error) {
	if s.next != nil {
		return s.next(ctx, filter, after, through)
	}
	if after < s.bounds.Floor {
		return obs.Item{}, obs.ErrRetention
	}
	for _, item := range s.items {
		if item.Position() > after && item.Position() <= through {
			return item, nil
		}
	}
	return obs.Item{}, io.EOF
}

type authorize func(context.Context, model.TenantScope, work.ID, obs.Permission, obs.Target) error

func (a authorize) Authorize(ctx context.Context, tenant model.TenantScope, access work.ID, permission obs.Permission, target obs.Target) error {
	return a(ctx, tenant, access, permission, target)
}

func allow(context.Context, model.TenantScope, work.ID, obs.Permission, obs.Target) error { return nil }

func request(t *testing.T) obs.Request {
	t.Helper()
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2},
		ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	subject, err := model.NewSubject(model.SubjectID{5}, model.SubjectAutomation)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := model.NewTenantScope(subject, work.ScopeEnvironment, scope)
	if err != nil {
		t.Fatal(err)
	}
	return obs.Request{Tenant: tenant, AccessID: work.ID{6}, Target: obs.Target{Scope: scope, Application: work.ID{7}}}
}

func service(t *testing.T, source obs.Source, policy authorize) (*obs.Service, *testkit.Clock, *obs.Metrics) {
	t.Helper()
	clock, metric := testkit.NewClock(now), &obs.Metrics{}
	svc, err := obs.NewService(source, policy, clock, [32]byte{1}, metric)
	if err != nil {
		t.Fatal(err)
	}
	return svc, clock, metric
}

func logItem(t *testing.T, position uint64, target obs.Target, text string) obs.Item {
	t.Helper()
	records := obs.Records{Redactor: redact.New("synthetic-canary")}
	item, err := records.Log(position, target, now.Add(-time.Second), obs.RuntimeLog, text, false)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func collect(t *testing.T, svc *obs.Service, req obs.Request) []map[string]any {
	t.Helper()
	stream, err := svc.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	var result []map[string]any
	err = stream.WriteNDJSON(t.Context(), func(_ context.Context, line []byte) error {
		result = append(result, decode(t, line))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()
	if len(line) > obs.MaxRecordBytes || len(line) == 0 || line[len(line)-1] != '\n' || bytes.Count(line, []byte("\n")) != 1 {
		t.Fatalf("invalid NDJSON framing at length %d", len(line))
	}
	var value map[string]any
	if err := json.Unmarshal(line, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func cursor(t *testing.T, record map[string]any) string {
	t.Helper()
	token, ok := record["cursor"].(string)
	if !ok || len(token) > 1024 || !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(token) {
		t.Fatalf("invalid cursor in %v", record)
	}
	return token
}

func assertEnd(t *testing.T, line map[string]any, reason string) {
	t.Helper()
	if line["kind"] != "end" || line["reason"] != reason {
		t.Fatalf("end = %+v, want %s", line, reason)
	}
}

func TestNDJSONContractAndResume(t *testing.T) {
	req := request(t)
	req.Target.Service = "api"
	req.Limit = 1
	src := &history{bounds: obs.Bounds{Head: 2}, items: []obs.Item{
		logItem(t, 1, req.Target, "\x1b[31mcanary: synthetic-canary\x1b[0m"),
		logItem(t, 2, req.Target, strings.Repeat("<", 15*1024)),
	}}
	svc, _, metric := service(t, src, allow)
	first := collect(t, svc, req)
	assertEnd(t, first[1], "limit")
	req.Cursor = cursor(t, first[0])
	if first[1]["cursor"] != req.Cursor || first[0]["entry"].(map[string]any)["text"] != redact.Mask {
		t.Fatalf("first page = %+v", first)
	}
	req.Limit = 20
	second := collect(t, svc, req)
	if len(second) != 2 || cursor(t, second[0]) == req.Cursor || second[0]["entry"].(map[string]any)["truncated"] != true {
		t.Fatalf("resume records: %d", len(second))
	}
	assertEnd(t, second[1], "complete")
	verifySchemas(t, "StreamRecord", append(first, second...)...)

	var output bytes.Buffer
	if err := metric.WritePrometheus(&output); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if strings.Count(text, "\n") != 12 || !strings.Contains(text, `codename_stream_records_total{kind="log"} 2`) ||
		strings.Contains(text, req.Target.Application.String()) || strings.Contains(text, req.Cursor) {
		t.Fatalf("unexpected metrics: %s", text)
	}
}

func verifySchemas(t *testing.T, name string, items ...map[string]any) {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if err := doc.ValidateSchemaJSON(doc.Components.Schemas[name].Value, item, openapi3.EnableJSONSchema2020()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCursorTamperingBindingAndExpiration(t *testing.T) {
	req := request(t)
	src := &history{bounds: obs.Bounds{Head: 1}, items: []obs.Item{logItem(t, 1, req.Target, "first")}}
	svc, clock, _ := service(t, src, allow)
	req.Cursor = cursor(t, collect(t, svc, req)[0])
	assertInvalidCursors(t, svc, req)

	src.bounds = obs.Bounds{Floor: 2, Head: 3}
	src.items = []obs.Item{logItem(t, 3, req.Target, "first retained")}
	req.Cursor = expired(t, svc, req)
	if got := collect(t, svc, req)[0]["entry"].(map[string]any)["text"]; got != "first retained" {
		t.Fatalf("retention recovery log = %s", got)
	}
	clock.Advance(24 * time.Hour)
	req.Cursor = expired(t, svc, req)
	if len(collect(t, svc, req)) != 2 {
		t.Fatal("fresh recovery cursor did not retain the original time window")
	}
}

func assertInvalidCursors(t *testing.T, service *obs.Service, req obs.Request) {
	t.Helper()
	for name, change := range map[string]func(*obs.Request){
		"tampered": func(r *obs.Request) {
			r.Cursor = strings.Replace(r.Cursor, r.Cursor[5:6], "_", 1)
			if r.Cursor == req.Cursor {
				r.Cursor = r.Cursor[:5] + "A" + r.Cursor[6:]
			}
		},
		"oversize":   func(r *obs.Request) { r.Cursor = strings.Repeat("A", 1025) },
		"line-break": func(r *obs.Request) { r.Cursor = r.Cursor[:5] + "\n" + r.Cursor[6:] },
		"credential": func(r *obs.Request) { r.AccessID = work.ID{9} },
		"app":        func(r *obs.Request) { r.Target.Application = work.ID{9} },
		"service":    func(r *obs.Request) { r.Target.Service = "other" },
		"release":    func(r *obs.Request) { r.Target.Release = work.ID{9} },
		"time":       func(r *obs.Request) { r.From = now.Add(-time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := req
			change(&changed)
			if _, err := service.Open(t.Context(), changed); !errors.Is(err, obs.ErrInvalidCursor) {
				t.Fatalf("cursor accepted: %v", err)
			}
		})
	}
}

func expired(t *testing.T, svc *obs.Service, req obs.Request) string {
	t.Helper()
	var gone *obs.ExpiredCursor
	_, err := svc.Open(t.Context(), req)
	if !errors.Is(err, errcode.STREAM001) || !errors.As(err, &gone) || gone.FirstAvailable == "" {
		t.Fatalf("expected recovery position, got %v", err)
	}
	return gone.FirstAvailable
}

func TestOperationScopeAndLogPermission(t *testing.T) {
	req := request(t)
	req.Target.Operation = work.ID{10}
	req.IncludeLogs = true
	source := &history{}
	svc, _, _ := service(t, source, func(_ context.Context, _ model.TenantScope, _ work.ID, permission obs.Permission, _ obs.Target) error {
		if permission == obs.ReadLogs {
			return errcode.AUTH002
		}
		return nil
	})
	if _, err := svc.Open(t.Context(), req); !errors.Is(err, errcode.AUTH002) {
		t.Fatalf("includeLogs without permission: %v", err)
	}
	req.IncludeLogs = false
	step := uint32(0)
	progress, err := (obs.Records{}).Progress(1, req.Target, now.Add(-time.Second), model.OperationVerify, &step)
	if err != nil {
		t.Fatal(err)
	}
	source.bounds.Head = 2
	source.items = []obs.Item{progress, logItem(t, 2, req.Target, "private")}
	items := collect(t, svc, req)
	if len(items) != 2 || items[0]["kind"] != "progress" || items[0]["step"] != float64(0) {
		t.Fatalf("operation stream = %+v", items)
	}
	assertEnd(t, items[1], "unavailable")
	verifySchemas(t, "StreamRecord", items...)
}

func TestScopeDefenseAndPerRecordRevocation(t *testing.T) {
	req := request(t)
	for name, mutate := range map[string]func(*obs.Target){
		"organization": func(t *obs.Target) { t.Scope.OrganizationID = work.ID{20} },
		"project":      func(t *obs.Target) { t.Scope.ProjectID = work.ID{20} },
		"environment":  func(t *obs.Target) { t.Scope.EnvironmentID = work.ID{20} },
		"application":  func(t *obs.Target) { t.Application = work.ID{20} },
		"policy":       func(t *obs.Target) { t.Service = "restricted" },
	} {
		t.Run(name, func(t *testing.T) {
			target := req.Target
			mutate(&target)
			src := &history{bounds: obs.Bounds{Head: 1}, items: []obs.Item{logItem(t, 1, target, "private record")}}
			svc, _, _ := service(t, src, func(_ context.Context, _ model.TenantScope, _ work.ID, _ obs.Permission, t obs.Target) error {
				if t.Service == "restricted" {
					return errcode.AUTH002
				}
				return nil
			})
			out := collect(t, svc, req)
			if len(out) != 1 || out[0]["cursor"] != nil {
				t.Fatalf("scope leak: %+v", out)
			}
			reason := "unavailable"
			if name == "policy" {
				reason = "revoked"
			}
			assertEnd(t, out[0], reason)
		})
	}
}

func otherOrganization(t *testing.T, req obs.Request) obs.Request {
	t.Helper()
	req.Target.Scope.OrganizationID = work.ID{21}
	tenant, err := model.NewTenantScope(req.Tenant.Subject(), work.ScopeEnvironment, req.Target.Scope)
	if err != nil {
		t.Fatal(err)
	}
	req.Tenant = tenant
	return req
}

func TestBlockedSinkResumesFromLastCompleteRecord(t *testing.T) {
	req := request(t)
	items := []obs.Item{logItem(t, 1, req.Target, "one"), logItem(t, 2, req.Target, "two"), logItem(t, 3, req.Target, "three")}
	src := &history{bounds: obs.Bounds{Head: 3}}
	var pulls atomic.Int32
	other := otherOrganization(t, req)
	otherLog := logItem(t, 1, other.Target, "other organization")
	src.next = func(_ context.Context, filter obs.Filter, after, _ uint64) (obs.Item, error) {
		if filter.Target.Scope == other.Target.Scope {
			if after == 0 {
				return otherLog, nil
			}
			return obs.Item{}, io.EOF
		}
		pulls.Add(1)
		return items[after], nil
	}
	svc, _, _ := service(t, src, allow)
	stream, err := svc.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	blocked := make(chan struct{})
	last := make(chan string, 1)
	result := make(chan error, 1)
	go func() {
		accepted := false
		result <- stream.WriteNDJSON(ctx, func(ctx context.Context, line []byte) error {
			if !accepted {
				accepted = true
				var record struct{ Cursor string }
				if err := json.Unmarshal(line, &record); err != nil {
					return err
				}
				last <- record.Cursor
				return nil
			}
			close(blocked)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("sink did not block on the second line")
	}
	if rows := collect(t, svc, other); len(rows) != 2 || rows[0]["entry"].(map[string]any)["text"] != "other organization" {
		t.Fatalf("second organization stalled or read the wrong data: %+v", rows)
	}
	if pulls.Load() != 2 {
		t.Fatalf("pulled %d records before blocked sink accepted the second", pulls.Load())
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("blocked stream = %v", err)
	}
	req.Cursor = <-last
	out := collect(t, svc, req)
	if len(out) != 3 || out[0]["entry"].(map[string]any)["text"] != "two" ||
		out[1]["entry"].(map[string]any)["text"] != "three" {
		t.Fatalf("resume = %+v", out)
	}
}
