//go:build integration

package postgres_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/codename-dev/codename/internal/client/cli"
	localmcp "github.com/codename-dev/codename/internal/client/mcp"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

var (
	pathParameter = regexp.MustCompile(`\{(\w+)\}`)
	// The exposure manifest is a flat list per listener; the integration boundary keeps YAML parsers out.
	managementList = regexp.MustCompile(`(?m)^management:\n((?:  - \w+\n)+)(?:[a-z]|\z)`)
	readGrants     = []string{"organizations:read", "projects:read", "environments:read", "applications:read",
		"inventory:read", "releases:read", "logs:read", "operations:read", "events:read", "audit:read", "routes:read",
		"providers:read", "secrets:read-metadata", "backups:read", "sources:read", "registries:read", "notifications:read"}
	allToolsets = []string{"read", "deploy", "config", "routes", "servers", "backups"}
)

// IR6-B-01: REST, CLI and MCP return the same result, problem code and event IDs on the real API process.
func TestSurfaceParity(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up"))
	testAPIProcessWith(t, ctx, admin, root, dsns, false, func(f *apiFixture, installation, otherOrg work.ID, key []byte) {
		h := newHierarchyFixture(t, f, admin, installation, otherOrg, dsns["api"], key)
		h.projects(t)
		h.environments(t)
		h.applications(t)
		s := newSurfaces(t, h, root)
		t.Run("ExposedOperations", s.exposedOperations)
		t.Run("HumanCommands", s.humanCommands)
		t.Run("MCPReadTools", s.readTools)
		t.Run("MCPToolsets", s.mcpToolsets)
		t.Run("ManagementAccess", s.managementAccess)
		t.Run("PlanReplayAndEventIDs", s.planReplay)
		t.Run("ApprovedPlanApply", s.approvedPlanApply)
		t.Run("AIRateLimits", s.aiRateLimits)
		t.Run("AIApplyLimit", s.aiApplyLimit)
		t.Run("AIKillSwitchRace", s.aiKillSwitchRace)
		t.Run("AIWriteGate", s.aiWriteGate)
		t.Run("ReadOutputSafety", s.readOutputSafety)
		t.Run("AIExecutionAfterDisable", s.aiExecutionAfterDisable)
		t.Run("LogLimits", s.logLimits)
		t.Run("DestructiveConfirmation", s.destructiveConfirmation)
	})
}

type surfaceOp struct {
	ID, Method, Path, Risk string
	MCP                    struct {
		Exposure, Name string
		Toolset        []string
	} `json:"x-codename-mcp"`
	Body    bool
	Command string
}

type surfaces struct {
	*hierarchyFixture
	spec    []byte
	ops     map[string]surfaceOp
	exposed []string
	ids     map[string]string
	reader  string
}

func newSurfaces(t *testing.T, h *hierarchyFixture, root string) *surfaces {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile(filepath.Join(root, "api/openapi/openapi.yaml"))
	require(t, err)
	spec, err := json.Marshal(doc)
	require(t, err)
	s := &surfaces{hierarchyFixture: h, spec: spec, ops: map[string]surfaceOp{}, ids: map[string]string{}}
	var document struct {
		Paths map[string]map[string]json.RawMessage
	}
	require(t, json.Unmarshal(spec, &document))
	for path, item := range document.Paths {
		for method, raw := range item {
			var op struct {
				surfaceOp
				OperationID string          `json:"operationId"`
				RiskLevel   string          `json:"x-codename-risk"`
				RequestBody json.RawMessage `json:"requestBody"`
			}
			if method == "parameters" || json.Unmarshal(raw, &op) != nil || op.OperationID == "" {
				continue
			}
			op.ID, op.Method, op.Path, op.Risk, op.Body = op.OperationID, strings.ToUpper(method), path, op.RiskLevel, op.RequestBody != nil
			s.ops[op.ID] = op.surfaceOp
		}
	}
	for _, entry := range cli.Catalog() {
		op := s.ops[entry.ID]
		op.Command = entry.Command
		s.ops[entry.ID] = op
	}
	data, err := os.ReadFile(filepath.Join(root, "internal/cp/rest/exposure.yaml"))
	require(t, err)
	block := managementList.FindSubmatch(data)
	if block == nil {
		t.Fatal("exposure.yaml의 management 목록을 읽을 수 없음")
	}
	for _, id := range regexp.MustCompile(`\w+`).FindAll(block[1], -1) {
		s.exposed = append(s.exposed, string(id))
	}
	org := h.orgID()
	s.ids["orgId"], s.ids["projectId"], s.ids["environmentId"], s.ids["appId"] =
		org.String(), h.ref.ProjectID.String(), h.ref.EnvironmentID.String(), h.app.String()
	for param, table := range map[string]string{"operationId": "operations", "planId": "change_plans", "approvalId": "approvals",
		"tokenId": "api_tokens", "releaseId": "releases", "agentId": "agents"} {
		var value string
		require(t, h.admin.QueryRow(h.ctx, "SELECT coalesce((SELECT id::text FROM codename."+table+
			" WHERE org_id=$1 ORDER BY id LIMIT 1), '')", org).Scan(&value))
		if value == "" {
			t.Logf("%s 시드 없음: 임의 ID로 대조", table)
		}
		s.ids[param] = value
	}
	// The hierarchy fixture stores a service type outside the OpenAPI enum, which MCP rightly refuses to return.
	_, err = h.admin.Exec(h.ctx, `UPDATE codename.applications SET spec=jsonb_set(spec, '{services,deploy-web,type}', '"web"')
WHERE org_id=$1 AND id=$2`, org, h.app)
	require(t, err)
	s.reader = s.newReader(t, allToolsets)
	return s
}

func (s *surfaces) id(t *testing.T, param string) string {
	if s.ids[param] == "" {
		s.ids[param] = newFixtureID(t).String()
	}
	return s.ids[param]
}

type outcome struct {
	Code string
	Body any
}

func (o outcome) String() string {
	data, _ := json.Marshal(o.Body)
	return o.Code + " " + string(data[:min(len(data), 400)])
}

func decodeOutcome(t *testing.T, ok bool, code string, body []byte) outcome {
	t.Helper()
	var value any
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &value); err != nil {
			t.Fatalf("JSON이 아닌 응답: %q", body)
		}
	}
	if ok {
		return outcome{Code: "ok", Body: value}
	}
	if code == "" {
		problem, _ := value.(map[string]any)
		code, _ = problem["code"].(string)
	}
	return outcome{Code: code}
}

func (s *surfaces) rest(t *testing.T, op surfaceOp, token, body, key string) outcome {
	t.Helper()
	path := pathParameter.ReplaceAllStringFunc(op.Path, func(match string) string { return s.id(t, match[1:len(match)-1]) })
	headers := map[string]string{"Accept": "application/json", "Accept-Language": "en"}
	if op.Method == http.MethodPost {
		headers["Idempotency-Key"] = key
	}
	var payload any
	if op.Body {
		payload = json.RawMessage(body)
	}
	result := s.send(s.ctx, false, op.Method, path, token, payload, headers)
	require(t, result.err)
	return decodeOutcome(t, result.status < 300, "", result.body)
}

func (s *surfaces) cli(t *testing.T, op surfaceOp, token, body, key string, extra ...string) (outcome, string) {
	t.Helper()
	args := slices.Concat(strings.Fields(op.Command), []string{"-o", "json"}, extra)
	command, _, err := cli.New(s.ctx, cli.Options{}).Find(strings.Fields(op.Command))
	require(t, err)
	for _, match := range pathParameter.FindAllStringSubmatch(op.Path, -1) {
		flag := strings.ToLower(regexp.MustCompile(`([a-z])([A-Z])`).ReplaceAllString(match[1], "$1-$2"))
		if command.Flags().Lookup(flag) != nil {
			args = append(args, "--"+flag, s.id(t, match[1]))
		}
	}
	if command.Flags().Lookup("from-stdin") != nil {
		args = append(args, "--from-stdin")
	}
	if command.Flags().Lookup("idempotency-key") != nil {
		args = append(args, "--idempotency-key", key)
	}
	var stdout, stderr bytes.Buffer
	exit := cli.Run(s.ctx, args, s.cliOptions(token, strings.NewReader(body), &stdout, &stderr))
	return decodeOutcome(t, exit == 0, "", stdout.Bytes()), stderr.String()
}

func (s *apiFixture) cliOptions(token string, stdin *strings.Reader, stdout, stderr *bytes.Buffer) cli.Options {
	server := strings.Replace(s.origin, "http:", "https:", 1)
	return cli.Options{
		Stdin: stdin, Stdout: stdout, Stderr: stderr,
		Getenv: func(key string) string {
			return map[string]string{"CODENAME_SERVER": server, "CODENAME_TOKEN": token}[key]
		},
		NewClient: func(_ context.Context, link cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(s.origin, client.WithHTTPClient(s.management),
				client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
					req.Header.Set("Authorization", "Bearer "+token)
					if link.Accept != "" {
						req.Header.Set("Accept", link.Accept)
					}
					return nil
				}))
		},
	}
}

// Generic requests use an empty object body: most writes fail validation the same way on each surface.
func (s *surfaces) exposedOperations(t *testing.T) {
	// Human commands combine HTTP calls or need a separate proof and request file.
	special := strings.Fields("applyChangePlan streamOperation approveApproval approveApprovalBatch approveEnrollment createToken denyApproval enableAI finishLogin finishStepUp logout reauthenticate revokeToken startLogin startStepUp")
	var compared int
	for _, id := range s.exposed {
		op, known := s.ops[id]
		if !known || op.Command == "" {
			t.Errorf("%s: OpenAPI 또는 CLI 매핑 없음", id)
			continue
		}
		if slices.Contains(special, id) {
			continue
		}
		key := "parity-" + strings.ToLower(rand.Text())
		body, stdin, extra := "{}", "{}", []string(nil)
		if id == "planSecretSet" {
			// The CLI takes the key from argv and the raw value from stdin, so both surfaces get one valid request.
			body = `{"key":"PARITY_SECRET","value":"synthetic-parity","purpose":"build","baseGeneration":0}`
			stdin, extra = "synthetic-parity", []string{"PARITY_SECRET", "--purpose", "build", "--base-generation", "0"}
		}
		cliResult, _ := s.cli(t, op, s.token, stdin, key, extra...)
		restResult := s.rest(t, op, s.token, body, key)
		if !reflect.DeepEqual(restResult, cliResult) {
			t.Errorf("%s: REST %s, CLI %s", id, restResult, cliResult)
		}
		compared++
	}
	t.Logf("REST·CLI 대조 %d건", compared)
	if want := len(s.exposed) - len(special); compared != want {
		t.Fatalf("REST·CLI 대조 %d건, 예상 %d건", compared, want)
	}
}

type mcpSession struct {
	t   *testing.T
	in  *os.File
	out *bufio.Reader
	seq int
}

func (s *surfaces) mcp(t *testing.T, token string, sets []string, budget ...int) *mcpSession {
	t.Helper()
	api, err := client.NewClientWithResponses(s.origin, client.WithHTTPClient(s.management),
		client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Accept", "application/json")
			return nil
		}))
	require(t, err)
	serverIn, clientIn, err := os.Pipe()
	require(t, err)
	clientOut, serverOut, err := os.Pipe()
	require(t, err)
	ctx, cancel := context.WithCancel(s.ctx)
	stopped := make(chan error, 1)
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = serverIn, serverOut
	go func() {
		if len(budget) == 0 {
			stopped <- localmcp.ServeStdio(ctx, bytes.NewReader(s.spec), api, sets)
		} else {
			stopped <- localmcp.ServeStdioWithBudget(ctx, bytes.NewReader(s.spec), api, sets, budget[0])
		}
		_ = serverOut.Close()
	}()
	session := &mcpSession{t: t, in: clientIn, out: bufio.NewReader(clientOut)}
	// The transport binds the process stdio when it connects, so restore it after the first exchange.
	session.rpc("server/discover", map[string]any{})
	os.Stdin, os.Stdout = stdin, stdout
	t.Cleanup(func() {
		cancel()
		_ = clientIn.Close()
		<-stopped
		for _, file := range []*os.File{serverIn, clientOut} {
			_ = file.Close()
		}
	})
	return session
}

type rpcReply struct {
	Result struct {
		StructuredContent json.RawMessage
		IsError           bool
		Tools             []struct {
			Name        string
			Annotations struct{ ReadOnlyHint, DestructiveHint bool }
		}
		NextCursor string
	}
	Error *struct{ Message string }
}

func (m *mcpSession) rpc(method string, params map[string]any) rpcReply {
	m.t.Helper()
	m.seq++
	params["_meta"] = map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "parity", "version": "0.1.0"},
	}
	frame, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.seq, "method": method, "params": params})
	require(m.t, err)
	_, err = m.in.Write(append(frame, '\n'))
	require(m.t, err)
	line, err := m.out.ReadBytes('\n')
	require(m.t, err)
	var reply rpcReply
	require(m.t, json.Unmarshal(line, &reply))
	return reply
}

func (m *mcpSession) call(name string, args map[string]any) outcome {
	m.t.Helper()
	reply := m.rpc("tools/call", map[string]any{"name": name, "arguments": args})
	if reply.Error != nil {
		return outcome{Code: reply.Error.Message}
	}
	return decodeOutcome(m.t, !reply.Result.IsError, "", reply.Result.StructuredContent)
}

func (m *mcpSession) tools() map[string]bool {
	m.t.Helper()
	names, cursor := map[string]bool{}, ""
	for {
		reply := m.rpc("tools/list", map[string]any{"cursor": cursor})
		for _, tool := range reply.Result.Tools {
			if names[tool.Name] || !tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint {
				m.t.Fatalf("중복 또는 쓰기 주석 도구: %s", tool.Name)
			}
			names[tool.Name] = true
		}
		if reply.Result.NextCursor == "" {
			return names
		}
		cursor = reply.Result.NextCursor
	}
}

func (s *surfaces) toolArguments(t *testing.T, op surfaceOp, body string) map[string]any {
	args := map[string]any{}
	for _, match := range pathParameter.FindAllStringSubmatch(op.Path, -1) {
		args[match[1]] = s.id(t, match[1])
	}
	if op.Body {
		args["body"] = json.RawMessage(body)
	}
	return args
}

// Every MCP tool answers like REST and the CLI with the same AI read credential; write tools stay unregistered.
func (s *surfaces) newReader(t *testing.T, toolsets []string) string {
	t.Helper()
	return s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(), Permissions: readGrants,
		Toolsets: toolsets, Risk: model.RiskRead, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
}

func (s *surfaces) readTools(t *testing.T) {
	token := s.newReader(t, allToolsets)
	session := s.mcp(t, token, allToolsets)
	registered := session.tools()
	until := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	var compared int
	for _, id := range slices.Sorted(func(yield func(string) bool) {
		for id := range s.ops {
			if !yield(id) {
				return
			}
		}
	}) {
		op := s.ops[id]
		if op.MCP.Exposure != "tool" {
			continue
		}
		if op.Risk != "read" {
			if registered[op.MCP.Name] || session.call(op.MCP.Name, map[string]any{}).Code != "E-MCP-001" {
				t.Errorf("%s: 쓰기 도구가 노출됨", op.MCP.Name)
			}
			continue
		}
		if !registered[op.MCP.Name] {
			t.Errorf("%s: 읽기 도구 누락", op.MCP.Name)
			continue
		}
		body := s.readBody(t, id)
		args, extra := s.toolArguments(t, op, body), []string(nil)
		if id == "listAudit" {
			// Reads are audited, so a fixed upper bound keeps each surface from seeing the previous surface's read.
			op.Path += "?until=" + until
			args["until"], extra = until, []string{"--until", until}
		}
		if compared == 35 {
			token = s.newReader(t, allToolsets)
			session = s.mcp(t, token, allToolsets)
		}
		restResult := s.rest(t, op, token, body, "")
		cliResult, _ := s.cli(t, op, token, body, "", extra...)
		mcpResult := session.call(op.MCP.Name, args)
		if !reflect.DeepEqual(restResult, cliResult) || !reflect.DeepEqual(restResult, mcpResult) {
			t.Errorf("%s: REST %s, CLI %s, MCP %s", id, restResult, cliResult, mcpResult)
		}
		compared++
	}
	t.Logf("세 표면 대조 %d건", compared)
	if compared != len(registered) {
		t.Fatalf("세 표면 대조 %d건, 등록 도구 %d건", compared, len(registered))
	}
}

func (s *surfaces) readBody(t *testing.T, id string) string {
	switch id {
	case "explainPlacement":
		var group string
		require(t, s.admin.QueryRow(s.ctx, "SELECT group_id::text FROM codename.placements WHERE org_id=$1 AND id=$2",
			s.orgID(), s.placement).Scan(&group))
		return fmt.Sprintf(`{"applicationRef":%q,"service":"deploy-web","groupRef":%q,"replicas":1}`, s.app, group)
	case "validateSpec", "diffSpec":
		return `{"documents":[{"apiVersion":"codename.example/v1alpha1","kind":"PlacementGroup","metadata":{"name":"parity-group"},` +
			`"spec":{"runtime":"docker","targetRefs":[{"kind":"Server","uid":"` + newFixtureID(t).String() + `"}]}}]}`
	default:
		return "{}"
	}
}

// SEC-REQ-028: getAccess, the CLI status and the local status share the seven comparison keys and warnings.
func (s *surfaces) planReplay(t *testing.T) {
	op := s.ops["planProjectCreate"]
	key := "parity-" + strings.ToLower(rand.Text())
	body := `{"name":"parity-project","baseGeneration":0}`
	rest := s.rest(t, op, s.token, body, key)
	replay, _ := s.cli(t, op, s.token, body, key)
	if rest.Code != "ok" || !reflect.DeepEqual(rest, replay) {
		t.Fatalf("계획 재전송: REST %s, CLI %s", rest, replay)
	}
	var plan client.ChangePlan
	data, err := json.Marshal(rest.Body)
	require(t, err)
	require(t, json.Unmarshal(data, &plan))
	match := `"` + string(plan.Status.Digest) + `"`
	headers := map[string]string{"If-Match": match, "Idempotency-Key": key}
	var applied client.Operation
	s.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", s.token, map[string]any{}, headers, 202, &applied)
	var stdout, stderr bytes.Buffer
	exit := cli.Run(s.ctx, []string{"plan", "apply", plan.Metadata.Uid.String(), "--if-match", match, "--yes",
		"--no-wait", "--idempotency-key", key, "-o", "json"}, s.cliOptions(s.token, strings.NewReader(""), &stdout, &stderr))
	var again client.Operation
	if exit != 0 || json.Unmarshal(stdout.Bytes(), &again) != nil || again.Metadata.Uid != applied.Metadata.Uid {
		t.Fatalf("적용 재전송 작업 ID: exit %d, %s %s", exit, stdout.String(), stderr.String())
	}
	s.ids["operationId"] = applied.Metadata.Uid.String()
	session := s.mcp(t, s.reader, nil)
	for _, id := range []string{"getOperation", "listEvents", "listOperations"} {
		op := s.ops[id]
		restResult := s.rest(t, op, s.reader, "", "")
		cliResult, _ := s.cli(t, op, s.reader, "", "")
		mcpResult := session.call(op.MCP.Name, s.toolArguments(t, op, ""))
		if restResult.Code != "ok" || !reflect.DeepEqual(restResult, cliResult) || !reflect.DeepEqual(restResult, mcpResult) {
			t.Errorf("%s 이벤트·작업 ID: REST %s, CLI %s, MCP %s", id, restResult, cliResult, mcpResult)
		}
	}
	events, _ := s.rest(t, s.ops["listEvents"], s.reader, "", "").Body.(map[string]any)
	if !strings.Contains(fmt.Sprint(events), applied.Metadata.Uid.String()) {
		t.Fatal("적용한 작업의 이벤트가 목록에 없음")
	}
}

// D-046: plan_apply sends `{}` without approvalRef, so the server must bind the plan's human approval exactly once.
