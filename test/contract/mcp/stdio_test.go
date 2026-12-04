package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	localmcp "github.com/codename-dev/codename/internal/client/mcp"
	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
)

const (
	uid              = "00000000-0000-4000-8000-000000000001"
	rpcInvalidParams = -32602
	rpcInternal      = -32603
)

type wire struct {
	t       *testing.T
	in      io.Writer
	out     *bufio.Reader
	id      int
	stopped <-chan error
}

type reply struct {
	Version string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func specJSON(t *testing.T) []byte {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return encode(t, doc)
}

func encode(t *testing.T, data any) []byte {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func start(t *testing.T, spec []byte, api *openapi.ClientWithResponses, sets []string) *wire {
	t.Helper()
	stdin, clientIn := pipe(t)
	clientOut, stdout := pipe(t)
	previousIn, previousOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = stdin, stdout
	stopped := make(chan error, 1)
	go func() {
		stopped <- localmcp.ServeStdio(t.Context(), bytes.NewReader(spec), api, sets)
		_ = stdout.Close()
		close(stopped)
	}()
	t.Cleanup(func() {
		_ = clientIn.Close()
		_ = clientOut.Close()
		for err := range stopped {
			if err != nil && !errors.Is(err, t.Context().Err()) {
				t.Errorf("MCP 종료: %v", err)
			}
		}
		os.Stdin, os.Stdout = previousIn, previousOut
	})
	return &wire{t: t, in: clientIn, out: bufio.NewReader(clientOut), stopped: stopped}
}

func pipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	if err := r.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := w.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return r, w
}

func (w *wire) startSession() {
	w.t.Helper()
	var result struct {
		SupportedVersions []string
		Meta              struct {
			ServerInfo struct{ Name string } `json:"io.modelcontextprotocol/serverInfo"`
		} `json:"_meta"`
	}
	w.rpc("server/discover", nil).decode(w.t, &result)
	if !slices.Equal(result.SupportedVersions, []string{"2026-07-28"}) || result.Meta.ServerInfo.Name != "codename" {
		w.t.Fatalf("초기 협상: %+v", result)
	}
}

func (w *wire) send(data any) {
	w.t.Helper()
	if err := json.NewEncoder(w.in).Encode(data); err != nil {
		w.t.Fatal(err)
	}
}

func (w *wire) rpc(method string, params map[string]any) reply {
	w.t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "contract-test", "version": "0.1.0"},
	}
	w.id++
	w.send(map[string]any{"jsonrpc": "2.0", "id": w.id, "method": method, "params": params})
	line, err := w.out.ReadBytes('\n')
	if err != nil {
		w.t.Fatalf("%s 응답: %v", method, err)
	}
	var result reply
	if err := json.Unmarshal(line, &result); err != nil || result.Version != "2.0" || result.ID != w.id {
		w.t.Fatalf("%s JSON-RPC 응답 형식: %v (id=%d)", method, err, result.ID)
	}
	return result
}

func (r reply) decode(t *testing.T, target any) {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("[mutation assertion] JSON-RPC 오류: %+v", r.Error)
	}
	if err := json.Unmarshal(r.Result, target); err != nil {
		t.Fatal(err)
	}
}

func (w *wire) call(name string, args any) reply {
	w.t.Helper()
	return w.rpc("tools/call", map[string]any{"name": name, "arguments": args})
}

func (r reply) requireError(t *testing.T, code int, message string) {
	t.Helper()
	if r.Error == nil || r.Error.Code != code || r.Error.Message != message {
		t.Fatalf("[mutation assertion] 예상 JSON-RPC 오류 %d %q, 실제 %+v", code, message, r.Error)
	}
}

func newAPI(t *testing.T, handler http.HandlerFunc) *openapi.ClientWithResponses {
	t.Helper()
	var actions []string
	for _, op := range readCatalog(t) {
		if op.MCP.Exposure == "tool" {
			actions = append(actions, op.ID)
		}
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodOptions {
			handler(w, r)
			return
		}
		switch r.URL.Path {
		case "/api/v1/access":
			w.Header().Set("Codename-MCP-Toolsets", strings.Join(allSets, ","))
			w.Header().Set("Codename-MCP-Operations", strings.Join(actions, ","))
		case "/api/v1/change-plans/" + uid:
			w.Header().Set("Codename-MCP-Original-Operation", "planAppDeploy")
		default:
			t.Errorf("지원하지 않는 MCP 메타데이터 요청: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	api, err := openapi.NewClientWithResponses(backend.URL, openapi.WithHTTPClient(backend.Client()),
		openapi.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Accept", "application/json")
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	return api
}

type toolDescription struct {
	Name        string
	InputSchema struct {
		Properties map[string]json.RawMessage
	}
	OutputSchema struct{ Type string }
	Annotations  struct{ ReadOnlyHint, DestructiveHint bool }
}

func (w *wire) listTools() map[string]toolDescription {
	w.t.Helper()
	tools := map[string]toolDescription{}
	cursor := ""
	for {
		var page struct {
			Tools      []toolDescription
			NextCursor string
		}
		w.rpc("tools/list", map[string]any{"cursor": cursor}).decode(w.t, &page)
		for _, tool := range page.Tools {
			if _, exists := tools[tool.Name]; exists || tool.OutputSchema.Type != "object" {
				w.t.Fatalf("도구 중복 또는 출력 스키마 누락: %s", tool.Name)
			}
			tools[tool.Name] = tool
		}
		if page.NextCursor == "" {
			return tools
		}
		if page.NextCursor == cursor {
			w.t.Fatal("도구 목록 커서가 전진하지 않음")
		}
		cursor = page.NextCursor
	}
}

func TestStdioCatalog(t *testing.T) {
	spec := specJSON(t)
	catalog := readCatalog(t)
	api := newAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("목록에서 REST 요청 발생")
		w.WriteHeader(http.StatusInternalServerError)
	})
	t.Run("기본", func(t *testing.T) {
		checkCatalog(t, start(t, spec, api, nil), catalogNames(catalog, []string{"read", "deploy"}))
	})
	t.Run("전체", func(t *testing.T) {
		checkCatalog(t, start(t, spec, api, allSets), architectureTools(t))
	})
}

func architectureTools(t *testing.T) map[string]string {
	t.Helper()
	table, err := os.ReadFile("../testdata/architecture-a9.1.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| [^|]+ ↔ `([a-z0-9_]+)` \\| A[.]9 \\| [^|]+ · `(read|safe|change|sensitive|destructive)`[^|]*\\| v0[.]1 ·")
	tools := map[string]string{}
	for _, match := range row.FindAllStringSubmatch(string(table), -1) {
		if _, exists := tools[match[1]]; exists {
			t.Fatalf("A.9.1 중복 도구: %s", match[1])
		}
		tools[match[1]] = match[2]
	}
	if len(tools) != 100 {
		t.Fatalf("A.9.1 v0.1 도구 수 = %d, 예상 = 100", len(tools))
	}
	return tools
}

var allSets = []string{"read", "deploy", "config", "routes", "servers", "backups"}

type catalogEntry = struct {
	ID   string `json:"operationId"`
	Risk string
	MCP  struct {
		Exposure, Name string
		Toolset        []string
	}
}

func readCatalog(t *testing.T) []catalogEntry {
	t.Helper()
	raw, err := os.ReadFile("../testdata/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog []catalogEntry
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	return catalog
}

func catalogNames(catalog []catalogEntry, sets []string) map[string]string {
	names := map[string]string{}
	for _, op := range catalog {
		if op.MCP.Exposure == "tool" &&
			slices.ContainsFunc(op.MCP.Toolset, func(set string) bool { return slices.Contains(sets, set) }) {
			names[op.MCP.Name] = op.Risk
		}
	}
	return names
}

func checkCatalog(t *testing.T, w *wire, names map[string]string) {
	t.Helper()
	w.startSession()
	tools := w.listTools()
	if len(tools) != len(names) {
		t.Fatalf("[mutation assertion] 도구 수 = %d, 예상 = %d", len(tools), len(names))
	}
	for name := range names {
		if _, exists := tools[name]; !exists {
			t.Errorf("도구 누락: %s", name)
		}
	}
	for name, tool := range tools {
		read := names[name] == "read"
		if tool.Annotations.ReadOnlyHint != read || tool.Annotations.DestructiveHint == read {
			t.Errorf("%s 위험 등급의 도구 주석 불일치: %s", names[name], name)
		}
		for _, field := range []string{"scope", "Codename-Step-Up", "Codename-Confirmation", "follow"} {
			if tool.InputSchema.Properties[field] != nil {
				t.Errorf("[mutation assertion] %s 입력에 서버 파생·사람 전용 필드 %s", name, field)
			}
		}
	}
	logs := tools["app_logs"]
	if logs.Name != "" && (!logs.Annotations.ReadOnlyHint || logs.InputSchema.Properties["follow"] != nil) {
		t.Errorf("로그 입력/주석: %+v", logs)
	}
}

func TestStdioInputFrame(t *testing.T) {
	spec := specJSON(t)
	var calls atomic.Int32
	api := newAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	session := start(t, spec, api, nil)
	session.startSession()
	frame := `{"jsonrpc":"2.0","method":"ping","id":99,"params":{"payload":"` + strings.Repeat("x", 128<<10) + "\"}}\n"
	_, _ = io.WriteString(session.in, frame)
	if line, err := session.out.ReadBytes('\n'); !errors.Is(err, io.EOF) || len(line) != 0 {
		t.Fatalf("상한 초과 프레임 처리: %d bytes, %v", len(line), err)
	}
	err := <-session.stopped
	if err == nil || err.Error() != "E-MCP-002" || calls.Load() != 0 {
		t.Fatalf("상한 초과 프레임: %v, REST 호출 %d건", err, calls.Load())
	}
}
