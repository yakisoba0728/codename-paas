package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
)

func testSpec(t *testing.T) []byte {
	t.Helper()
	catalog, err := os.ReadFile("../../../test/contract/testdata/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		ID                 string `json:"operationId"`
		Path, Method, Risk string
		MCP                object
	}
	if err := json.Unmarshal(catalog, &entries); err != nil {
		t.Fatal(err)
	}
	paths := map[string]object{}
	for _, entry := range entries {
		if entry.MCP["exposure"] != "tool" {
			continue
		}
		if paths[entry.Path] == nil {
			paths[entry.Path] = object{}
		}
		op := object{"operationId": entry.ID, "x-codename-risk": entry.Risk, "x-codename-mcp": entry.MCP,
			"responses": object{"200": object{"content": jsonContent("Generic")}}}
		addTestSchemas(entry.ID, op)
		paths[entry.Path][strings.ToLower(entry.Method)] = op
	}
	components, err := os.ReadFile("testdata/components.json")
	if err != nil {
		t.Fatal(err)
	}
	document := object{"openapi": "3.1.0", "paths": paths, "components": json.RawMessage(components)}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func addTestSchemas(id string, op object) {
	switch id {
	case "getAppLogs":
		params := []object{
			{"in": "query", "name": "limit", "schema": object{"type": "integer", "minimum": 1}},
			{"in": "query", "name": "follow", "schema": object{"type": "boolean"}},
		}
		for _, name := range []string{"orgId", "projectId", "environmentId", "appId"} {
			params = append(params, object{"in": "path", "name": name, "required": true, "schema": object{"type": "string"}})
		}
		op["parameters"] = params
		op["responses"] = object{"200": object{"content": jsonContent("LogPage")}}
	case "explainPlacement":
		op["responses"] = object{"200": object{"content": jsonContent("PlacementExplanation")}}
	case "planEnvironmentCreate":
		op["requestBody"] = object{"required": true, "content": jsonContent("EnvironmentPlan")}
	}
}

func jsonContent(name string) object {
	return object{jsonMedia: object{"schema": object{"$ref": "#/components/schemas/" + name}}}
}

func TestCatalogRejectsInvalidContracts(t *testing.T) {
	spec := testSpec(t)
	for _, test := range []struct {
		name string
		spec io.Reader
		sets []string
	}{
		{name: "missing"},
		{name: "unknown toolset", spec: bytes.NewReader(spec), sets: []string{"all"}},
		{name: "multiple documents", spec: io.MultiReader(bytes.NewReader(spec), strings.NewReader("{}"))},
		{name: "duplicate tool name", spec: bytes.NewReader(bytes.ReplaceAll(spec, []byte(`"name":"org_show"`), []byte(`"name":"org_list"`)))},
		{name: "invalid tool name", spec: bytes.NewReader(bytes.ReplaceAll(spec, []byte(`"name":"org_show"`), []byte(`"name":"org-show"`)))},
		{name: "missing binding", spec: bytes.NewReader(bytes.ReplaceAll(spec, []byte(`"operationId":"getOrg"`), []byte(`"operationId":"futureOrg"`)))},
		{name: "missing operation", spec: bytes.NewReader(bytes.ReplaceAll(spec, []byte(`"exposure":"tool","name":"org_show"`), []byte(`"exposure":"excluded","name":"org_show"`)))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := loadCatalog(test.spec, test.sets); err == nil {
				t.Fatal("잘못된 OpenAPI 입력 또는 toolset 수락")
			}
		})
	}
}

func TestCatalogReferenceErrors(t *testing.T) {
	doc := document{Components: map[string]map[string]object{
		"schemas": {"Cycle": {"$ref": "#/components/schemas/Cycle"}},
	}}
	for _, value := range []object{
		nil, {"$ref": "#/components/schemas/Missing"}, {"$ref": "#/components/schemas/Cycle"},
		{"$ref": "https://invalid.example/schema"}, {"type": "string", "pattern": "["},
	} {
		if _, err := doc.compile(value); err == nil {
			t.Fatal("잘못된 스키마 수락")
		}
	}
	schema, err := doc.compile(object{
		"properties": object{"value": object{"$ref": "#/components/schemas/SmallInt", "maximum": 25}},
		"type":       "object",
	})
	if err == nil || schema != nil {
		t.Fatal("형제 키워드가 있는 미해결 참조 수락")
	}
}

func TestServeStdioMissingAPI(t *testing.T) {
	if err := ServeStdio(t.Context(), nil, nil, nil); !errors.Is(err, errTransport) {
		t.Fatalf("누락된 클라이언트: %v", err)
	}
}

func TestServeStdioEOF(t *testing.T) {
	spec := testSpec(t)
	in, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = in
	t.Cleanup(func() {
		os.Stdin = previous
		_ = in.Close()
	})
	api, err := openapi.NewClientWithResponses("http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	if err := ServeStdio(t.Context(), bytes.NewReader(spec), api, []string{"deploy"}); err != nil {
		t.Fatal(err)
	}
}

func TestToolResults(t *testing.T) {
	tools, problem, err := loadCatalog(bytes.NewReader(testSpec(t)), []string{"read", "deploy", "config", "routes", "servers", "backups"})
	if err != nil {
		t.Fatal(err)
	}
	var logs tool
	for _, tool := range tools {
		if tool.ID == "getAppLogs" {
			logs = tool
			break
		}
	}
	if logs.call == nil {
		t.Fatal("로그 도구 누락")
	}
	logs.call = func(_ context.Context, _ *openapi.ClientWithResponses, _ json.RawMessage) (apiResponse, error) {
		return apiResponse{status: 200, media: jsonMedia, body: []byte(`{"items":[],"truncated":false}`)}, nil
	}
	api := new(openapi.ClientWithResponses)
	handler := logs.handler(api, problem)
	req := &mcpsdk.CallToolRequest{Params: &mcpsdk.CallToolParamsRaw{}}
	requireRPC(t, handler, req, jsonrpc.CodeInvalidParams)
	req.Params.Arguments = []byte(`{"orgId":"00000000-0000-4000-8000-000000000001","projectId":"00000000-0000-4000-8000-000000000001","environmentId":"00000000-0000-4000-8000-000000000001","appId":"00000000-0000-4000-8000-000000000001","limit":1}`)
	if result, err := handler(t.Context(), req); err != nil || result.IsError {
		t.Fatalf("유효한 로그 결과: %v", err)
	}

	badCases := []apiResponse{
		{200, jsonMedia, []byte(`{"items":[]}`)},
		{200, "application/x-ndjson", []byte(`{"items":[],"truncated":false}`)},
		{200, jsonMedia, []byte(`{"items":[],"truncated":true,"truncated":false}`)},
		{200, jsonMedia, []byte(`null`)},
		{403, problemMedia, []byte(`{"status":400}`)},
	}
	for _, r := range badCases {
		if _, err := logs.result(r, nil, problem); err == nil {
			t.Errorf("잘못된 업스트림 응답 수락: %s", r.body)
		}
	}
}

func requireRPC(t *testing.T, handler mcpsdk.ToolHandler, req *mcpsdk.CallToolRequest, code int64) {
	t.Helper()
	_, err := handler(t.Context(), req)
	var rpc *jsonrpc.Error
	if !errors.As(err, &rpc) || rpc.Code != code {
		t.Fatalf("JSON-RPC 오류: %v", err)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestGeneratedLogBinding(t *testing.T) {
	raw := []byte(`{"orgId":"00000000-0000-4000-8000-000000000001","projectId":"00000000-0000-4000-8000-000000000002","environmentId":"00000000-0000-4000-8000-000000000003","appId":"00000000-0000-4000-8000-000000000004","limit":200,"cursor":"resume","until":"2026-12-03T00:00:00Z"}`)
	client := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("limit") != "200" || r.URL.Query().Get("cursor") != "resume" || r.URL.Query().Has("from") {
			t.Errorf("커서 조회 쿼리: %s", r.URL.RawQuery)
		}
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": {"application/json; charset=utf-8"}},
			Body:       io.NopCloser(strings.NewReader(`{"items":[],"truncated":false}`)),
		}, nil
	})}
	api, err := openapi.NewClientWithResponses("http://localhost", openapi.WithHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}
	call := bindings["getAppLogs"]
	if response, err := call(t.Context(), api, raw); err != nil || response.media != jsonMedia {
		t.Fatalf("생성 로그 호출: %v", err)
	}
	if _, err := call(t.Context(), api, []byte(`{"orgId":"not-a-uuid"}`)); !errors.Is(err, errInvalidInput) {
		t.Fatalf("잘못된 UUID: %v", err)
	}
}

// D-046: plan_apply carries no human evidence; the parity E2E sends this exact request to the real API.
func TestApplyBindingCarriesNoApprovalEvidence(t *testing.T) {
	ifMatch := `"sha256:` + strings.Repeat("a", 64) + `"`
	client := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "{}" || r.Header.Get("If-Match") != ifMatch || r.Header.Get("Idempotency-Key") != "apply-key" ||
			r.Header.Get("Codename-Step-Up") != "" || r.Header.Get("Codename-Confirmation") != "" {
			t.Errorf("plan_apply 요청: 본문 %q, 헤더 %v", body, r.Header)
		}
		return &http.Response{StatusCode: 202, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	})}
	api, err := openapi.NewClientWithResponses("http://localhost", openapi.WithHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"planId":"00000000-0000-4000-8000-000000000041","If-Match":` + strconv.Quote(ifMatch) + `,"Idempotency-Key":"apply-key"}`)
	if _, err := bindings["applyChangePlan"](t.Context(), api, raw); err != nil {
		t.Fatal(err)
	}
}

func TestReadResponseBudgets(t *testing.T) {
	for _, test := range []struct {
		media string
		body  io.Reader
	}{
		{"application/json; broken", strings.NewReader("")},
		{jsonMedia, iotest.ErrReader(io.ErrUnexpectedEOF)},
		{jsonMedia, strings.NewReader(strings.Repeat(" ", maxAPIResponse+1))},
	} {
		if _, err := readResponse(200, test.media, io.NopCloser(test.body)); err == nil {
			t.Fatal("잘못된 업스트림 본문 수락")
		}
	}
}

func TestProblemRedactsAndGuidesStepUp(t *testing.T) {
	doc, err := readDocument(bytes.NewReader(testSpec(t)))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := doc.compile(doc.Components["schemas"]["Problem"])
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"E-AUTH-003", "E-AUTH-002"} {
		payload := decodeObject([]byte(`{
			"type":"about:blank", "title":"Forbidden", "status":403, "detail":"token=synthetic-canary",
			"instance":"/apply", "code":"` + code + `", "requestId":"00000000-0000-4000-8000-000000000001",
			"retryable":false
		}`))
		result, err := problemResult(payload, 403, schema)
		if err != nil || !result.IsError || (len(result.Content) != 0) != (code == "E-AUTH-003") ||
			payload["detail"] != "[REDACTED]" {
			t.Fatalf("Problem %s 처리 실패: %v", code, err)
		}
	}
}

// R6AB-003: masking can push a Problem past its contract. Prose is clipped back to its limit, and any
// other field that no longer fits fails closed instead of leaving the schema.
func TestProblemRevalidatesAfterSanitize(t *testing.T) {
	schema, err := document{}.compile(object{"type": "object", "required": []any{"status", "title", "detail"},
		"properties": object{
			"status": object{"type": "integer"},
			"title":  object{"type": "string", "maxLength": 160},
			"detail": object{"type": "string", "maxLength": 1024},
			"errors": object{"type": "array", "items": object{"type": "object",
				"properties": object{"detail": object{"type": "string", "maxLength": 512}}}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	title := strings.TrimSpace(strings.Repeat("token=x ", 20))
	payload := decodeObject([]byte(`{"status":422,"title":` + strconv.Quote(title) + `,"detail":"d",` +
		`"errors":[{"detail":"password=hunter2 \u001b[31m"}]}`))
	result, err := problemResult(payload, 422, schema)
	if err != nil || !result.IsError {
		t.Fatalf("[mutation assertion] 정제 뒤 Problem 거부: %v", err)
	}
	clipped, _ := payload["title"].(string)
	if len(title) != 159 || utf8.RuneCountInString(clipped) != 160 || strings.Contains(clipped, "token=x") ||
		!validSchema(schema, payload) {
		t.Fatalf("제목 절단 실패: %d자 %q", utf8.RuneCountInString(clipped), clipped)
	}
	issue, _ := payload["errors"].([]any)[0].(object)
	if detail, _ := issue["detail"].(string); strings.Contains(detail, "hunter2") || strings.Contains(detail, "\x1b") ||
		!strings.Contains(detail, "[REDACTED]") {
		t.Fatalf("중첩 오류 정제 실패: %q", detail)
	}
	overflow := decodeObject([]byte(`{"status":422,"title":"t","detail":"d","errors":[{"detail":` +
		strconv.Quote(strings.TrimSpace(strings.Repeat("token=x ", 64))) + `}]}`))
	var rpcErr *jsonrpc.Error
	if _, err := problemResult(overflow, 422, schema); !errors.As(err, &rpcErr) || rpcErr.Code != jsonrpc.CodeInternalError {
		t.Fatalf("[mutation assertion] 정제 뒤 스키마를 벗어난 중첩 필드 수락: %v", err)
	}
}

func TestLogTextBudgetDoesNotSplitUTF8(t *testing.T) {
	block := object{"untrusted": true, "source": "build", "text": "가나다라", "truncated": false}
	budget := textBudget{remaining: 8}
	nested := object{"items": []any{object{"stream": "runtime", "entry": block}}}
	if !budget.project(nested) || block["text"] != "가나" || block["truncated"] != true || budget.remaining != 2 {
		t.Fatalf("UTF-8 잘림: %+v, 예산 %d", block, budget.remaining)
	}
}

// R6AB-008: the budget only shortens text; the server's source label stays whatever the block said.
func TestTextBudgetKeepsSourceLabels(t *testing.T) {
	blocks := []object{
		{"untrusted": true, "source": "github.branch", "text": "main", "truncated": false},
		{"untrusted": true, "source": "server-label", "text": strings.Repeat("a", 32), "truncated": false},
		{"untrusted": true, "source": "build", "text": "", "truncated": true},
	}
	payload := object{"approvedBranch": blocks[0], "metadata": object{"labels": object{"zone": blocks[1]}},
		"items": []any{object{"stream": "runtime", "entry": blocks[2]}}}
	budget := textBudget{remaining: 8}
	if !budget.project(payload) {
		t.Fatal("잘림 표시 누락")
	}
	for i, source := range []string{"github.branch", "server-label", "build"} {
		if blocks[i]["source"] != source || blocks[i]["untrusted"] != true {
			t.Errorf("[mutation assertion] 출처 변경: %v → %v", source, blocks[i]["source"])
		}
	}
}

func TestCatalogRegistersReadToolsOnly(t *testing.T) {
	spec := testSpec(t)
	for mask := 1; mask < 1<<len(knownSets); mask++ {
		var sets []string
		for i, set := range knownSets {
			if mask&(1<<i) != 0 {
				sets = append(sets, set)
			}
		}
		tools, _, err := loadCatalog(bytes.NewReader(spec), sets)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range tools {
			if tool.Risk != "read" {
				t.Fatalf("[mutation assertion] %v 묶음에 쓰기 도구 등록: %s", sets, tool.MCP.Name)
			}
		}
	}
}

func TestResultSanitizesEveryString(t *testing.T) {
	tools, problem, err := loadCatalog(bytes.NewReader(testSpec(t)), []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	var operation tool
	for _, tool := range tools {
		if tool.ID == "getOperation" {
			operation = tool
		}
	}
	canary := "cdn_ai_synthetic_canary_value"
	body := `{"status":{"problem":{"detail":"\u001b[31mtoken=` + canary + `\u202e"},"conditions":["\u0007ok",{"message":"` + canary + `"}]}}`
	result, err := operation.result(apiResponse{200, jsonMedia, []byte(body)}, nil, problem)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), canary) || strings.ContainsAny(string(data), "\x1b\x07\u202e") ||
		!strings.Contains(string(data), `"ok"`) {
		t.Fatalf("[mutation assertion] 정제되지 않은 출력: %s", data)
	}
	forged := apiResponse{200, jsonMedia, []byte(`{"labels":{"a\u001b[2Jb":"x"}}`)}
	if _, err := operation.result(forged, nil, problem); err == nil {
		t.Fatal("[mutation assertion] 제어 문자를 담은 키 수락")
	}
}

func TestResultRevalidatesSanitizedOutput(t *testing.T) {
	output, err := document{}.compile(object{"type": "object",
		"properties": object{"name": object{"type": "string", "pattern": "^[a-z=]+$"}}})
	if err != nil {
		t.Fatal(err)
	}
	probe := tool{output: output, status: 200}
	if _, err := probe.result(apiResponse{200, jsonMedia, []byte(`{"name":"token=abc"}`)}, nil, nil); err == nil {
		t.Fatal("[mutation assertion] 정제 뒤 출력 스키마를 어긴 결과 수락")
	}
	if _, err := probe.result(apiResponse{200, jsonMedia, []byte(`{"name":"abc"}`)}, nil, nil); err != nil {
		t.Fatalf("정상 결과 거부: %v", err)
	}
}

func TestConfiguredTextBudgetPreservesUTF8(t *testing.T) {
	value := object{"source": "test", "untrusted": true, "text": strings.Repeat("가", MaxTextBudget/3+1), "truncated": false}
	budget := textBudget{remaining: MaxTextBudget}
	if !budget.project(value) {
		t.Fatal("expected truncation at the configured budget")
	}
	if text := value["text"].(string); len(text) != MaxTextBudget-MaxTextBudget%3 || value["source"] != "test" {
		t.Fatalf("truncated text is %d bytes", len(text))
	}
}
