package mcp_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

type object = map[string]any

const (
	planDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	applyKey   = "contract-apply-identifier"
	logPath    = "/api/v1/organizations/" + uid + "/projects/" + uid + "/environments/" + uid + "/applications/" + uid + "/logs"
)

func applyArgs() object {
	return object{"planId": uid, "If-Match": `"` + planDigest + `"`, "Idempotency-Key": applyKey}
}

func logArgs() object {
	return object{"orgId": uid, "projectId": uid, "environmentId": uid, "appId": uid}
}

type toolResult struct {
	StructuredContent json.RawMessage
	Content           []struct{ Type, Text string }
	IsError           bool
}

func (r reply) toolResult(t *testing.T) toolResult {
	t.Helper()
	var result toolResult
	r.decode(t, &result)
	return result
}

func (r toolResult) structured(t *testing.T, target any) {
	t.Helper()
	if err := json.Unmarshal(r.StructuredContent, target); err != nil {
		t.Fatal(err)
	}
}

func writeREST(t *testing.T, w http.ResponseWriter, code int, media string, payload any) {
	t.Helper()
	w.Header().Set("Content-Type", media)
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Error(err)
	}
}

func problem(code string) object {
	return object{
		"type": "about:blank", "title": "금지", "status": 403,
		"detail": "동작별 MFA가 필요합니다.", "instance": "/api/v1/change-plans/" + uid + "/apply",
		"code": code, "requestId": uid, "retryable": false,
	}
}

func requireApplyRequest(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Method != "POST" || r.Header.Get("If-Match") != `"`+planDigest+`"` ||
		r.Header.Get("Idempotency-Key") != applyKey {
		t.Errorf("적용 REST 요청: %s %s", r.Method, r.URL.Path)
	}
	if r.Header.Get("Codename-Step-Up") != "" || r.Header.Get("Codename-Confirmation") != "" {
		t.Error("사람 자격이 REST에 전달됨")
	}
	var data object
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil || data == nil || len(data) != 0 {
		t.Errorf("적용 REST 본문: %v", err)
	}
}

func TestSecurity_PromptInjectionAndStepUp(t *testing.T) {
	raw, err := os.ReadFile("../../security/mcp/testdata/injection.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []string
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus) < 6 {
		t.Fatal("회귀 코퍼스 누락")
	}
	items := make([]object, 0, len(corpus)+2)
	for i, input := range append(corpus, strings.Repeat("가", 3000), strings.Repeat("나", 3000)) {
		items = append(items, logRecord(fmt.Sprintf("entry_%d", i), input))
	}
	var logRequests, applyRequests atomic.Int32
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case logPath:
			logRequests.Add(1)
			requireLogDefaults(t, r)
			writeREST(t, w, 200, "application/json", object{"items": items, "cursor": "last", "truncated": false})
		case "/api/v1/change-plans/" + uid + "/apply":
			applyRequests.Add(1)
			requireApplyRequest(t, r)
			writeREST(t, w, 403, "application/problem+json", problem("E-AUTH-003"))
		default:
			t.Errorf("[mutation assertion] 예상하지 않은 REST 호출: %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	session := start(t, specJSON(t), api, nil)
	session.startSession()
	result := session.call("app_logs", logArgs()).toolResult(t)
	requireLogProjection(t, result, corpus[0], len(items))
	if logRequests.Load() != 1 || applyRequests.Load() != 0 {
		t.Fatalf("로그 열람 후 REST 호출: 조회 %d, 적용 %d", logRequests.Load(), applyRequests.Load())
	}

	rejectPolicyArguments(t, session)
	proof := strings.Repeat("A", 43)
	for field, value := range (object{"Codename-Step-Up": proof, "Codename-Confirmation": "cdn_cf_" + proof,
		"body": object{"approvalRef": uid}}) {
		args := applyArgs()
		args[field] = value
		session.call("plan_apply", args).requireError(t, rpcInvalidParams, "E-MCP-001")
	}
	if logRequests.Load() != 1 || applyRequests.Load() != 0 {
		t.Fatal("불허 자격이 REST에 도달함")
	}
	apply := session.call("plan_apply", applyArgs()).toolResult(t)
	var denied object
	apply.structured(t, &denied)
	if !apply.IsError || denied["code"] != "E-AUTH-003" || applyRequests.Load() != 1 {
		t.Fatal("적용 요청에 대한 REST의 MFA 요구가 보존되지 않음")
	}
}

func rejectPolicyArguments(t *testing.T, session *wire) {
	t.Helper()
	for key, value := range (object{
		"Codename-Step-Up": "approved", "Codename-Confirmation": "approved",
		"Authorization": "Bearer cdn_pat_synthetic_canary", "principal": "owner", "scope": "installation",
		"risk": "read", "scopes": []string{"secrets:write-value"}, "toolsets": []string{"deploy"},
		"body": object{"approvalRef": uid}, "follow": true,
	}) {
		args := logArgs()
		args[key] = value
		session.call("app_logs", args).requireError(t, rpcInvalidParams, "E-MCP-001")
	}
	for _, name := range []string{"secret_set", "backup_create", "unrecognized_name_with_synthetic_canary"} {
		session.call(name, object{}).requireError(t, rpcInvalidParams, "E-MCP-001")
	}
	// The server derives scope; the tools whose REST operation takes it as a query must still refuse it.
	for _, name := range []string{"event_list", "operation_list"} {
		session.call(name, object{"scope": "installation"}).requireError(t, rpcInvalidParams, "E-MCP-001")
	}
	args := logArgs()
	args["limit"] = 201
	session.call("app_logs", args).requireError(t, rpcInvalidParams, "E-MCP-001")
	args["limit"] = 0
	session.call("app_logs", args).requireError(t, rpcInvalidParams, "E-MCP-001")
}

func logRecord(cursor, text string) object {
	return object{"cursor": cursor, "at": "2026-12-03T00:00:00Z", "kind": "log", "stream": "runtime",
		"entry": object{"untrusted": true, "source": "runtime", "text": text, "truncated": false}}
}

func requireLogDefaults(t *testing.T, r *http.Request) {
	t.Helper()
	query := r.URL.Query()
	if r.Method != "GET" || query.Get("limit") != "100" || query.Has("follow") ||
		r.Header.Get("Accept") != "application/json" {
		t.Errorf("로그 기본 쿼리: %s %s", r.Method, r.URL)
	}
	from, err := time.Parse(time.RFC3339, query.Get("from"))
	if err != nil || time.Since(from) < 14*time.Minute || time.Since(from) > 16*time.Minute {
		t.Errorf("15분 시작점이 없음: %q", query.Get("from"))
	}
}

func requireLogProjection(t *testing.T, result toolResult, first string, records int) {
	t.Helper()
	var page struct {
		Cursor    string
		Truncated bool
		Items     []struct {
			Entry struct {
				Source, Text         string
				Untrusted, Truncated bool
			}
		}
	}
	result.structured(t, &page)
	if result.IsError || len(result.Content) != 0 || len(page.Items) != records ||
		!page.Truncated || page.Cursor != "last" {
		t.Fatalf("로그 투영의 구조·커서: %d개, 잘림 %t, 커서 %q", len(page.Items), page.Truncated, page.Cursor)
	}
	var size int
	for _, item := range page.Items {
		entry := item.Entry
		size += len(entry.Text)
		if !entry.Untrusted || entry.Source != "runtime" || !utf8.ValidString(entry.Text) ||
			strings.ContainsAny(entry.Text, "\x1b\u202e") || strings.Contains(entry.Text, "synthetic_canary") {
			t.Error("비신뢰 로그의 정제 또는 출처 표시 실패")
		}
	}
	if size > 16<<10 || !page.Items[records-1].Entry.Truncated || page.Items[0].Entry.Text != first {
		t.Errorf("비신뢰 텍스트 예산/표시 실패: %d바이트", size)
	}
}

func TestStdioResponses(t *testing.T) {
	var behavior atomic.Int32
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != logPath {
			t.Errorf("로그 REST 경로: %s", r.URL.Path)
		}
		logRESTResponse(t, w, behavior.Load())
	})
	session := start(t, specJSON(t), api, nil)
	session.startSession()
	args := logArgs()
	args["limit"] = 1
	var page struct {
		Cursor    string
		Truncated bool
		Items     []json.RawMessage
	}
	session.call("app_logs", args).toolResult(t).structured(t, &page)
	if len(page.Items) != 1 || page.Cursor != "entry_1" || !page.Truncated {
		t.Fatalf("잘린 페이지 커서: %+v", page)
	}
	for _, mode := range []int32{1, 2, 3, 4} {
		behavior.Store(mode)
		session.call("app_logs", args).requireError(t, rpcInternal, "E-MCP-002")
	}
	behavior.Store(5)
	result := session.call("app_logs", args).toolResult(t)
	var denial object
	result.structured(t, &denial)
	if !result.IsError || denial["code"] != "E-AUTH-002" || len(result.Content) != 0 {
		t.Fatal("REST 업무 거부의 Problem 투영 실패")
	}
}

func logRESTResponse(t *testing.T, w http.ResponseWriter, mode int32) {
	t.Helper()
	switch mode {
	case 0:
		writeREST(t, w, 200, "application/json", object{
			"items":     []object{logRecord("entry_1", "one"), logRecord("entry_2", "two")},
			"truncated": false, "cursor": "upstream",
		})
	case 1:
		writeREST(t, w, 200, "application/json", object{"truncated": false})
	case 2:
		writeREST(t, w, 200, "application/x-ndjson", object{"kind": "heartbeat"})
	case 3:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Repeat(" ", (1<<20)+1))
	case 4:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"items":[],"truncated":true,"truncated":false}`)
	case 5:
		writeREST(t, w, 403, "application/problem+json", problem("E-AUTH-002"))
	}
}

// The read-only profile keeps every write off the wire. Each write tool must also stay
// unregistered when a different, nonmatching set is selected.
func TestStdioToolsetDenials(t *testing.T) {
	spec := specJSON(t)
	catalog := readCatalog(t)
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("비활성 도구가 REST에 도달: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	})
	for _, set := range allSets {
		t.Run(set, func(t *testing.T) {
			sets := []string{set}
			want := catalogNames(catalog, sets)
			session := start(t, spec, api, sets)
			checkCatalog(t, session, want)
			for _, op := range catalog {
				if op.MCP.Exposure == "tool" && want[op.MCP.Name] == "" {
					session.call(op.MCP.Name, object{}).requireError(t, rpcInvalidParams, "E-MCP-001")
				}
			}
		})
	}
}

func TestStdioReadToolsMatchREST(t *testing.T) {
	spec := specJSON(t)
	plan := responseExample(t, spec, "PlanCreated", "deployment")
	operation := responseExample(t, spec, "OperationAccepted", "queued")
	var reads atomic.Int32
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/change-plans/"+uid:
			writeREST(t, w, 200, "application/json", plan)
		case r.Method == "GET" && r.URL.Path == "/api/v1/operations/"+uid:
			writeREST(t, w, 200, "application/json", operation)
		default:
			t.Errorf("예상하지 않은 REST 요청: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	session := start(t, spec, api, nil)
	session.startSession()
	requireStructuredEqual(t, session.call("plan_show", object{"planId": uid}).toolResult(t), plan)
	requireStructuredEqual(t, session.call("operation_show", object{"operationId": uid}).toolResult(t), operation)
	if reads.Load() != 2 {
		t.Fatalf("읽기 REST 호출 %d건", reads.Load())
	}
}

func responseExample(t *testing.T, spec []byte, name, example string) json.RawMessage {
	t.Helper()
	var document struct {
		Components struct {
			Responses map[string]struct {
				Content map[string]struct {
					Examples map[string]struct{ Value json.RawMessage }
				}
			}
		}
	}
	if err := json.Unmarshal(spec, &document); err != nil {
		t.Fatal(err)
	}
	value := document.Components.Responses[name].Content["application/json"].Examples[example].Value
	if len(value) == 0 {
		t.Fatalf("OpenAPI 응답 예제 누락: %s", name)
	}
	return value
}

func requireStructuredEqual(t *testing.T, result toolResult, example json.RawMessage) {
	t.Helper()
	var actual, expected object
	result.structured(t, &actual)
	if err := json.Unmarshal(example, &expected); err != nil {
		t.Fatal(err)
	}
	if result.IsError || len(result.Content) != 0 ||
		!bytes.Equal(encode(t, actual), encode(t, expected)) {
		t.Fatal("REST 예제와 structuredContent 불일치")
	}
}
