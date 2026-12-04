package mcp_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"testing"
)

const (
	docsPlan    = "00000000-0000-4000-8000-000000000041"
	docsMissing = "00000000-0000-4000-8000-000000000049"
	docsBroken  = "00000000-0000-4000-8000-000000000050"
	docsLogPath = "/api/v1/organizations/00000000-0000-4000-8000-000000000001/projects/00000000-0000-4000-8000-000000000002" +
		"/environments/00000000-0000-4000-8000-000000000003/applications/00000000-0000-4000-8000-000000000042/logs"
)

var (
	docsExchange  = regexp.MustCompile("(?s)<!-- mcp:(request|response) -->\n```json\n(.*?)\n```")
	docsFence     = regexp.MustCompile("(?m)^```")
	docsReadTools = regexp.MustCompile(`읽기 도구 (\d+)개`)
)

func TestDocsExamples(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/mcp.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	blocks := docsExchange.FindAllStringSubmatch(doc, -1)
	if len(blocks) == 0 || len(blocks)%2 != 0 || len(docsFence.FindAllStringIndex(doc, -1)) != 2*len(blocks) {
		t.Fatalf("docs/mcp.md 예제 블록 %d개가 요청·응답 쌍이 아니거나 재생하지 않는 코드 블록이 있음", len(blocks))
	}
	spec := specJSON(t)
	session := start(t, spec, newAPI(t, docsREST(t, spec)), []string{"read"})
	for i := 0; i < len(blocks); i += 2 {
		if blocks[i][1] != "request" || blocks[i+1][1] != "response" {
			t.Fatalf("docs/mcp.md 예제 %d: 요청 다음에 응답이 와야 함", i/2+1)
		}
		session.send(docsJSON(t, blocks[i][2]))
		line, err := session.out.ReadBytes('\n')
		if err != nil {
			t.Fatalf("docs/mcp.md 예제 %d 응답: %v", i/2+1, err)
		}
		if got, want := encode(t, docsJSON(t, string(line))), encode(t, docsJSON(t, blocks[i+1][2])); !bytes.Equal(got, want) {
			t.Errorf("docs/mcp.md 예제 %d 응답이 문서와 다름\n실제: %s\n문서: %s", i/2+1, got, want)
		}
	}
	count := docsReadTools.FindStringSubmatch(doc)
	if tools := len(session.listTools()); count == nil || count[1] != strconv.Itoa(tools) {
		t.Errorf("docs/mcp.md의 읽기 도구 수 %v, 실제 등록 %d개", count, tools)
	}
}

func docsJSON(t *testing.T, text string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatalf("예제 JSON 해석: %v\n%s", err, text)
	}
	return value
}

func docsREST(t *testing.T, spec []byte) http.HandlerFunc {
	plan := responseExample(t, spec, "PlanCreated", "deployment")
	missing := problem("E-RES-001")
	missing["status"], missing["title"] = 404, "찾을 수 없음"
	missing["detail"], missing["instance"] = "요청한 작업을 찾을 수 없습니다.", "/api/v1/operations/"+docsMissing
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/change-plans/" + docsPlan:
			writeREST(t, w, 200, "application/json", plan)
		case docsLogPath:
			requireLogDefaults(t, r)
			writeREST(t, w, 200, "application/json", object{"cursor": "c2", "truncated": false, "items": []object{
				logRecord("c1", "\x1b[32mlistening\x1b[0m on :8080"),
				logRecord("c2", "token=synthetic-canary ready"),
			}})
		case "/api/v1/operations/" + docsMissing:
			writeREST(t, w, 404, "application/problem+json", missing)
		case "/api/v1/operations/" + docsBroken:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
		default:
			t.Errorf("문서 예제가 예상하지 않은 REST 요청: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}
}
