package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/getkin/kin-openapi/openapi3"
)

const (
	docsOrigin  = "https://manage.codename.example"
	docsPlan    = "/api/v1/change-plans/00000000-0000-4000-8000-000000000041"
	docsMissing = "/api/v1/change-plans/00000000-0000-4000-8000-000000000049"
	docsLogs    = "/api/v1/organizations/" + orgID + "/projects/" + projectID + "/environments/" + envID +
		"/applications/00000000-0000-4000-8000-000000000042/logs"
	docsAccess = `{"accessProfile":"public","publicExposure":true,"listenAddresses":["203.0.113.10"],"listenPorts":[443,80],` +
		`"managementTlsTermination":"local","adminMfaConfigured":true,"loginRateLimitEnabled":true,` +
		`"isolationProfile":"standard","managementOrigin":"https://manage.codename.example"}`
	docsOrgs = `{"items":[{"apiVersion":"codename.example/v1alpha1","kind":"Organization","metadata":{"uid":"` + orgID +
		`","name":"studio","generation":1,"resourceVersion":"rv-1","createdAt":"2026-12-03T00:00:00Z",` +
		`"updatedAt":"2026-12-03T00:00:00Z"},"spec":{},"status":{"phase":"Ready","observedGeneration":1,"conditions":[]}}]}`
	docsNotFound = `{"type":"https://docs.codename.example/problems/E-RES-001","title":"존재하지 않거나 숨겨진 자원",` +
		`"status":404,"detail":"계획을 찾을 수 없습니다.","instance":"urn:uuid:` + requestID + `","code":"E-RES-001",` +
		`"requestId":"` + requestID + `","retryable":false}`
	docsRecords = `{"kind":"log","cursor":"c1","at":"2026-12-03T00:00:00Z","stream":"runtime","entry":{"untrusted":true,"source":"runtime","text":"listening on :8080","truncated":false}}
{"kind":"log","cursor":"c2","at":"2026-12-03T00:00:01Z","stream":"runtime","entry":{"untrusted":true,"source":"runtime","text":"GET /healthz 200","truncated":false}}
{"kind":"end","at":"2026-12-03T00:00:01Z","cursor":"c2","reason":"complete"}
`
)

type consoleStep struct {
	line            int
	command, output string
}

func TestDocsExamples(t *testing.T) {
	document, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	requireFixtures(t, document)
	env := map[string]string{"CODENAME_TOKEN": canary}
	options := optionsFor(t, docsServer(t, document), env)
	backend := env["CODENAME_SERVER"]
	delete(env, "CODENAME_SERVER")
	connect := options.NewClient
	options.NewClient = func(ctx context.Context, connection cli.Connection) (client.ClientInterface, error) {
		if connection.Origin != docsOrigin {
			t.Errorf("문서 밖 출처로 연결함: %q", connection.Origin)
		}
		connection.Origin = backend
		return connect(ctx, connection)
	}
	for _, step := range consoleSteps(t) {
		step.run(t, options, env)
	}
}

func requireFixtures(t *testing.T, document *openapi3.T) {
	t.Helper()
	fixtures := map[string][]string{
		"AccessStatus":     {docsAccess},
		"OrganizationPage": {docsOrgs},
		"Problem":          {docsNotFound},
		"StreamRecord":     strings.Split(strings.TrimSpace(docsRecords), "\n"),
	}
	for name, values := range fixtures {
		for _, value := range values {
			var data any
			if err := json.Unmarshal([]byte(value), &data); err != nil {
				t.Fatal(err)
			}
			if err := document.Components.Schemas[name].Value.VisitJSON(data); err != nil {
				t.Fatalf("문서 fixture가 OpenAPI %s 스키마와 다름: %v", name, err)
			}
		}
	}
}

func docsServer(t *testing.T, document *openapi3.T) http.HandlerFunc {
	plan := docsExample(t, document, "PlanCreated", "deployment")
	operation := docsExample(t, document, "OperationAccepted", "queued")
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/access":
			respond(w, 200, docsAccess)
		case "GET /api/v1/organizations":
			respond(w, 200, docsOrgs)
		case "GET " + docsPlan:
			respond(w, 200, plan)
		case "POST " + docsPlan + "/apply":
			if r.Header.Get("If-Match") != `"sha256:`+strings.Repeat("a", 64)+`"` || r.Header.Get("Idempotency-Key") == "" {
				t.Error("검토한 digest나 멱등 키 없이 계획 적용을 요청함")
			}
			respond(w, 202, operation)
		case "GET " + docsMissing:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, docsNotFound)
		case "GET " + docsLogs:
			if r.URL.Query().Get("limit") != "2" || r.Header.Get("Accept") != "application/x-ndjson" {
				t.Errorf("로그 요청 형식: %s, Accept %q", r.URL.RawQuery, r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, docsRecords)
		default:
			t.Errorf("문서 예제가 예상하지 않은 REST 요청: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}
}

func docsExample(t *testing.T, document *openapi3.T, response, example string) string {
	t.Helper()
	value, err := json.Marshal(document.Components.Responses[response].Value.Content["application/json"].Examples[example].Value.Value)
	if err != nil {
		t.Fatal(err)
	}
	return string(value)
}

func consoleSteps(t *testing.T) []consoleStep {
	t.Helper()
	data, err := os.ReadFile("../../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	var steps []consoleStep
	block := -1
	for i, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "```") && block >= 0:
			block = -1
		case strings.HasPrefix(line, "```"):
			if line != "```console" {
				t.Fatalf("docs/cli.md:%d: 실행하지 않는 코드 블록 %q", i+1, line)
			}
			block = len(steps)
		case block < 0:
		case strings.HasPrefix(line, "$ "):
			steps = append(steps, consoleStep{line: i + 1, command: line[2:]})
		case len(steps) == block:
			t.Fatalf("docs/cli.md:%d: 명령 없이 시작한 출력", i+1)
		default:
			steps[len(steps)-1].output += line + "\n"
		}
	}
	if len(steps) == 0 || block >= 0 {
		t.Fatal("docs/cli.md에 실행할 예제가 없거나 코드 블록이 닫히지 않음")
	}
	return steps
}

func (step consoleStep) run(t *testing.T, options cli.Options, env map[string]string) {
	t.Helper()
	command, status := strings.CutSuffix(step.command, "; echo $?")
	command, merged := strings.CutSuffix(command, " 2>&1")
	words := shellWords(command)
	if len(words) == 2 && words[0] == "export" && step.output == "" {
		name, value, _ := strings.Cut(words[1], "=")
		env[name] = value
		return
	}
	if len(words) == 0 || words[0] != "codename" {
		t.Fatalf("docs/cli.md:%d: 실행할 수 없는 명령 %q", step.line, step.command)
	}
	var stdout, stderr bytes.Buffer
	options.Stdout, options.Stderr = &stdout, &stderr
	if merged {
		options.Stderr = &stdout
	}
	code := cli.Run(t.Context(), words[1:], options)
	if status {
		_, _ = fmt.Fprintln(&stdout, code)
	}
	if stdout.String() != step.output || stderr.Len() != 0 || code != 0 && !status {
		t.Errorf("docs/cli.md:%d `%s`\n종료 코드 %d, 블록 밖 stderr %q\n실제 출력:\n%s문서 출력:\n%s",
			step.line, step.command, code, stderr.String(), stdout.String(), step.output)
	}
}

func shellWords(line string) []string {
	var words []string
	var word strings.Builder
	quoted, started := false, false
	for _, char := range line {
		switch {
		case char == '\'':
			quoted, started = !quoted, true
		case char == ' ' && !quoted:
			if started {
				words = append(words, word.String())
			}
			word.Reset()
			started = false
		default:
			word.WriteRune(char)
			started = true
		}
	}
	if started {
		words = append(words, word.String())
	}
	return words
}

var (
	markdownLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	fencedCode   = regexp.MustCompile("(?ms)^```.*?^```")
)

// QR-15 broken links: every relative link in docs/*.md must reach a repository file and heading.
func TestDocsLinks(t *testing.T) {
	root, err := os.OpenRoot("../../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	repo := root.FS()
	docs, err := fs.Glob(repo, "docs/*.md")
	if err != nil || len(docs) == 0 {
		t.Fatalf("docs/*.md 문서 없음: %v", err)
	}
	links := 0
	for _, doc := range docs {
		data, err := fs.ReadFile(repo, doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range markdownLink.FindAllStringSubmatch(fencedCode.ReplaceAllString(string(data), ""), -1) {
			links++
			if broken := brokenLink(repo, doc, match[1]); broken != "" {
				t.Errorf("%s의 링크 %s: %s", doc, match[1], broken)
			}
		}
	}
	if links == 0 {
		t.Fatal("확인한 링크가 없음")
	}
}

func brokenLink(repo fs.FS, doc, link string) string {
	target, fragment, _ := strings.Cut(link, "#")
	if strings.Contains(target, ":") {
		return "외부 링크는 오프라인에서 확인할 수 없음"
	}
	name := doc
	if target != "" {
		name = path.Join(path.Dir(doc), target)
	}
	data, err := fs.ReadFile(repo, name)
	if err != nil {
		return "저장소에 대상 파일이 없음"
	}
	anchor, err := url.PathUnescape(fragment)
	if fragment != "" && (err != nil || !headingSlugs(string(data))[anchor]) {
		return "대상 문서에 같은 제목 앵커가 없음"
	}
	return ""
}

// headingSlugs follows GitHub anchors: lowercase, spaces to hyphens, punctuation dropped, -N for repeats.
func headingSlugs(markdown string) map[string]bool {
	slugs, seen := map[string]bool{}, map[string]int{}
	for _, line := range strings.Split(fencedCode.ReplaceAllString(markdown, ""), "\n") {
		title, heading := strings.CutPrefix(strings.TrimLeft(line, "#"), " ")
		if !heading || !strings.HasPrefix(line, "#") {
			continue
		}
		slug := strings.Map(func(char rune) rune {
			switch {
			case char == ' ':
				return '-'
			case char == '-' || char == '_' || unicode.IsLetter(char) || unicode.IsNumber(char) || unicode.IsMark(char):
				return unicode.ToLower(char)
			}
			return -1
		}, strings.TrimSpace(title))
		if count := seen[slug]; count > 0 {
			slugs[fmt.Sprintf("%s-%d", slug, count)] = true
		} else {
			slugs[slug] = true
		}
		seen[slug]++
	}
	return slugs
}
