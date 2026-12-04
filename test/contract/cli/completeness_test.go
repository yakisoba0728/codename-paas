package cli_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/getkin/kin-openapi/openapi3"
	"go.yaml.in/yaml/v3"
)

func TestCommandHelpAndExamples(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../testdata/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog []struct {
		ID string `json:"operationId"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil || len(catalog) == 0 {
		t.Fatalf("invalid operation catalog: %v", err)
	}
	expected := make([]string, 0, len(catalog))
	for _, op := range catalog {
		expected = append(expected, op.ID)
	}

	exposed := restExposure(t)
	checked := make([]string, 0, len(catalog))
	for _, path := range doc.Paths.Map() {
		for _, op := range path.Operations() {
			checked = append(checked, op.OperationID)
			t.Run(op.OperationID, func(t *testing.T) {
				if slices.Contains(exposed.Management, op.OperationID) || slices.Contains(exposed.Unix, op.OperationID) || slices.Contains(exposed.Webhook, op.OperationID) {
					checkCommandHelp(t, mapping(t, op), exposed.Management)
				}
			})
		}
	}
	slices.Sort(expected)
	slices.Sort(checked)
	if !slices.Equal(checked, expected) {
		t.Fatalf("checked operation IDs differ from the catalog: got %v, want %v", checked, expected)
	}
}

func checkCommandHelp(t *testing.T, op cli.Operation, exposed []string) {
	t.Helper()
	if !slices.Contains([]string{"read", "stream", "plan-apply", "direct"}, op.Flow) {
		t.Fatalf("invalid CLI flow: %q", op.Flow)
	}
	if op.ExcludedReason != "" {
		if op.ID != "receiveGitHubWebhook" || op.Command != "" {
			t.Fatalf("unexpected CLI exclusion: %+v", op)
		}
		return
	}
	if op.Transport == "unix" {
		if !slices.Contains([]string{"codename-server init", "codename-server status"}, op.Command) {
			t.Fatalf("unexpected local host command: %q", op.Command)
		}
		return
	}
	primary, variant, _ := strings.Cut(op.Command, " --")
	for _, command := range append([]string{primary}, op.Aliases...) {
		for _, language := range []string{"en", "ko"} {
			checkLocalizedHelp(t, op, command, variant, language, exposed)
		}
	}
}

func checkLocalizedHelp(t *testing.T, op cli.Operation, command, variant, language string, exposed []string) {
	t.Helper()
	result := invoke(t, cli.Options{}, append(strings.Fields(command), "--lang", language, "--help")...)
	requireStatus(t, result, 0)
	example := "codename " + command
	if variant != "" {
		example += " --" + variant
	}
	if result.errout != "" || !strings.Contains(result.out, cli.Text(language, "help.example")) ||
		!strings.Contains(result.out, example) || !strings.Contains(result.out, "# "+op.ID+"\n") {
		t.Errorf("%s (%s) has incomplete help or examples: %+v", command, language, result)
	}
	for _, next := range op.Then {
		if strings.Contains(result.out, next) != slices.Contains(exposed, next) {
			t.Errorf("missing follow-up %s in %s help", next, command)
		}
	}
}

func TestLanguageSelection(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		flag []string
		want string
	}{
		{"locale", map[string]string{"LC_ALL": "ko_KR.UTF-8", "LANG": "en_US"}, nil, "ko"},
		{"messages locale", map[string]string{"LC_MESSAGES": "ko_KR.UTF-8", "LANG": "en_US"}, nil, "ko"},
		{"environment", map[string]string{"CODENAME_LANG": "en", "LANG": "ko_KR"}, nil, "en"},
		{"flag", map[string]string{"CODENAME_LANG": "en", "LANG": "en_US"}, []string{"--lang=ko"}, "ko"},
		{"flag with value", map[string]string{"CODENAME_LANG": "ko", "LANG": "ko_KR"}, []string{"--lang", "en"}, "en"},
		{"default", nil, nil, "en"},
		{"environment locale", map[string]string{"CODENAME_LANG": "ko_KR.UTF-8"}, nil, "ko"},
		{"uppercase environment", map[string]string{"CODENAME_LANG": "KO"}, nil, "ko"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := cli.Options{Getenv: func(key string) string { return tc.env[key] }}
			got := invoke(t, options, append([]string{"app", "logs", "--help"}, tc.flag...)...)
			requireStatus(t, got, 0)
			if !strings.Contains(got.out, cli.Text(tc.want, "ui.output-format-table-json-yaml-ndjson")) {
				t.Fatalf("wrong help language: %+v", got)
			}
			got = invoke(t, options, append([]string{"app", "logs", "--does-not-exist"}, tc.flag...)...)
			requireStatus(t, got, 2)
			if !strings.Contains(got.errout, cli.Text(tc.want, "arguments")) {
				t.Fatalf("wrong diagnostic language: %+v", got)
			}
		})
	}
}

type errorAPI struct {
	client.ClientInterface
	code   errcode.Code
	status int
}

func (api errorAPI) GetAccess(context.Context, *client.GetAccessParams, ...client.RequestEditorFn) (*http.Response, error) {
	return api.problem()
}

func (api errorAPI) GetAppLogs(context.Context, client.OrgId, client.ProjectId, client.EnvironmentId, client.AppId,
	*client.GetAppLogsParams, ...client.RequestEditorFn) (*http.Response, error) {
	return api.problem()
}

func (api errorAPI) problem() (*http.Response, error) {
	if api.status == 0 {
		return nil, api.code
	}
	// The remote free text must never appear in localized diagnostics.
	body := fmt.Sprintf(`{"code":%q,"status":%d,"title":"remote-only-title","requestId":%q}`, api.code, api.status, requestID)
	return &http.Response{
		StatusCode: api.status, Header: http.Header{"Content-Type": {"application/problem+json"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestOutputFormatsAndEveryErrorExit(t *testing.T) {
	data, err := os.ReadFile("testdata/error-exits.txt")
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	entries := make(map[errcode.Code]bool)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "#") {
			continue
		}
		var code errcode.Code
		var httpCode, exit int
		if _, err := fmt.Sscan(scanner.Text(), &code, &httpCode, &exit); err != nil || entries[code] {
			t.Fatalf("invalid error fixture row %q: %v", scanner.Text(), err)
		}
		entries[code] = true
		t.Run(string(code), func(t *testing.T) {
			checkErrorFormats(t, errorAPI{code: code, status: httpCode}, exit)
		})
	}
	if err := scanner.Err(); err != nil || len(entries) != 56 {
		t.Fatalf("read %d error codes: %v", len(entries), err)
	}
}

func checkErrorFormats(t *testing.T, api errorAPI, exit int) {
	t.Helper()
	options := cli.Options{
		Getenv: func(key string) string {
			return map[string]string{
				"CODENAME_SERVER": "https://test.invalid", "CODENAME_TOKEN": canary, "CODENAME_ORG": orgID,
				"CODENAME_PROJECT": projectID, "CODENAME_ENVIRONMENT": envID,
			}[key]
		},
		NewClient: func(context.Context, cli.Connection) (client.ClientInterface, error) { return api, nil },
	}
	for _, lang := range []string{"en", "ko"} {
		for _, format := range []string{"table", "json", "yaml", "ndjson"} {
			t.Run(lang+"/"+format, func(t *testing.T) {
				checkErrorOutput(t, options, api, exit, lang, format)
			})
		}
	}
}

func checkErrorOutput(t *testing.T, options cli.Options, api errorAPI, exit int, lang, format string) {
	t.Helper()
	args := []string{"status"}
	if format == "ndjson" {
		args = []string{"logs", appID}
	}
	got := invoke(t, options, append(args, "--lang", lang, "-o", format)...)
	requireStatus(t, got, exit)
	if strings.Contains(got.out+got.errout, "remote-only-title") {
		t.Fatalf("remote human text leaked: %+v", got)
	}
	link := "https://docs.codename.example/problems/" + string(api.code)
	switch format {
	case "json", "yaml":
		checkMachineProblem(t, got, format, lang, api, link)
	case "table", "ndjson":
		if got.out != "" || !strings.Contains(got.errout, string(api.code)) || !strings.Contains(got.errout, link) {
			t.Fatalf("diagnostic channel or payload mismatch: %+v", got)
		}
	}
}

func checkMachineProblem(t *testing.T, got result, format, lang string, api errorAPI, link string) {
	t.Helper()
	var problem struct {
		Code      errcode.Code
		Title     string
		Detail    string
		Type      string
		Status    int
		RequestID string `json:"requestId" yaml:"requestId"`
	}
	decode := json.Unmarshal
	if format == "yaml" {
		decode = yaml.Unmarshal
	}
	if err := decode([]byte(got.out), &problem); err != nil {
		t.Fatal(err)
	}
	entry, _ := errcode.Lookup(api.code)
	if got.errout != "" || problem.Code != api.code || problem.Type != link || problem.Title == "" || problem.Detail == "" ||
		problem.Status != api.status || (api.status > 0 && problem.RequestID != requestID) || (problem.Title == entry.Title) != (lang == "ko") {
		t.Fatalf("invalid localized problem: %+v, stderr %q", problem, got.errout)
	}
}

type cliExposure struct {
	Management []string `yaml:"management"`
	Unix       []string `yaml:"unix"`
	Webhook    []string `yaml:"webhook"`
}

func restExposure(t *testing.T) cliExposure {
	t.Helper()
	source, err := os.ReadFile("../../../internal/cp/rest/exposure.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var exposed cliExposure
	if err := yaml.Unmarshal(source, &exposed); err != nil {
		t.Fatal(err)
	}
	return exposed
}

func TestIntegratedRESTCommandMappings(t *testing.T) {
	exposed := restExposure(t)
	catalog := make(map[string]cli.Operation)
	for _, op := range cli.Catalog() {
		catalog[op.ID] = op
	}
	root := cli.New(t.Context(), cli.Options{})
	for _, id := range exposed.Management {
		op := catalog[id]
		name, _, _ := strings.Cut(op.Command, " --")
		for _, path := range append([]string{name}, op.Aliases...) {
			cmd, rest, err := root.Find(strings.Fields(path))
			if err != nil || len(rest) != 0 || cmd == root || cmd.Hidden || !cmd.Runnable() ||
				!slices.Contains(strings.Split(cmd.Annotations["codename.operations"], ","), id) {
				t.Errorf("exposed management operation %q missing a registered command for %q", id, path)
			}
		}
	}
	for _, id := range exposed.Unix {
		if catalog[id].Transport != "unix" {
			t.Errorf("unexpected local host mapping: %+v", catalog[id])
		}
	}
	for _, id := range exposed.Webhook {
		if catalog[id].ExcludedReason == "" {
			t.Errorf("provider webhook is not excluded: %+v", catalog[id])
		}
	}
	assertHiddenManagementCommands(t, catalog, exposed.Management)
}

func assertHiddenManagementCommands(t *testing.T, catalog map[string]cli.Operation, exposed []string) {
	t.Helper()
	root := cli.New(t.Context(), cli.Options{})
	for id, op := range catalog {
		if slices.Contains(exposed, id) || op.Transport != "" || op.Command == "" || strings.Contains(op.Command, " --") {
			continue
		}
		cmd, _, err := root.Find(strings.Fields(op.Command))
		if err == nil && cmd != root && !cmd.Hidden {
			t.Errorf("unexposed operation %s is visible", id)
		}
	}
}
