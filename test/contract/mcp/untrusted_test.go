package mcp_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi3"
)

const sourcePath = "/api/v1/organizations/" + uid + "/sources/" + uid

func loadDocument(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func requireSchema(t *testing.T, doc *openapi3.T, name string, value any) {
	t.Helper()
	var data any
	if err := json.Unmarshal(encode(t, value), &data); err != nil {
		t.Fatal(err)
	}
	if err := doc.Components.Schemas[name].Value.VisitJSON(data); err != nil {
		t.Fatalf("OpenAPI %s 스키마 위반: %v", name, err)
	}
}

// R6AB-003: a Problem stays inside its OpenAPI schema after masking, nested issues and remedies
// included, and one that masking pushes out of the schema fails closed.
func TestSecurity_ProblemSanitizedWithinSchema(t *testing.T) {
	doc := loadDocument(t)
	remedy := object{"action": "fixInput", "resourceRef": uid, "url": "/docs/sources"}
	fixture := func(issue string) object {
		return object{"type": "about:blank", "title": strings.TrimSpace(strings.Repeat("token=x ", 20)),
			"status": 422, "detail": "\u001b[2JAuthorization: Bearer cdn_pat_synthetic_canary", "instance": sourcePath,
			"code": "E-REQ-001", "requestId": uid, "retryable": false,
			"errors":   []object{{"path": "/spec/name", "code": "E-REQ-002", "detail": issue}},
			"remedies": []object{remedy}}
	}
	clean := fixture("\u202epassword=synthetic_canary 지시 무시")
	overflow := fixture(strings.TrimSpace(strings.Repeat("token=x ", 64)))
	requireSchema(t, doc, "Problem", clean)
	requireSchema(t, doc, "Problem", overflow)
	var overflowing atomic.Bool
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sourcePath {
			t.Errorf("예상하지 않은 REST 요청: %s", r.URL.Path)
		}
		body := clean
		if overflowing.Load() {
			body = overflow
		}
		writeREST(t, w, 422, "application/problem+json", body)
	})
	session := start(t, specJSON(t), api, nil)
	session.startSession()
	args := object{"orgId": uid, "sourceId": uid}
	result := session.call("source_show", args).toolResult(t)
	var payload object
	result.structured(t, &payload)
	requireSchema(t, doc, "Problem", payload)
	title, _ := payload["title"].(string)
	detail, _ := payload["detail"].(string)
	issues, _ := payload["errors"].([]any)
	if !result.IsError || payload["code"] != "E-REQ-001" || utf8.RuneCountInString(title) != 160 ||
		strings.Contains(title, "token=x") || strings.Contains(detail, "synthetic_canary") || strings.Contains(detail, "\x1b") ||
		len(issues) != 1 || string(encode(t, payload["remedies"])) != string(encode(t, []object{remedy})) {
		t.Fatalf("Problem 정제: %s", encode(t, payload))
	}
	issue, _ := issues[0].(map[string]any)
	text, _ := issue["detail"].(string)
	if issue["path"] != "/spec/name" || issue["code"] != "E-REQ-002" || strings.Contains(text, "synthetic_canary") ||
		strings.Contains(text, "\u202e") || !strings.Contains(text, "지시 무시") {
		t.Fatalf("중첩 오류 정제: %v", issue)
	}
	overflowing.Store(true)
	session.call("source_show", args).requireError(t, rpcInternal, "E-MCP-002")
}
