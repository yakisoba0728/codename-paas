package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/getkin/kin-openapi/openapi3"
)

const (
	orgID     = "00000000-0000-4000-8000-000000000001"
	projectID = "00000000-0000-4000-8000-000000000002"
	envID     = "00000000-0000-4000-8000-000000000003"
	appID     = "00000000-0000-4000-8000-000000000004"
	requestID = "00000000-0000-4000-8000-000000000005"
	canary    = "synthetic-credential-leak-canary"
	appLogs   = "/api/v1/organizations/" + orgID + "/projects/" + projectID + "/environments/" + envID + "/applications/" + appID + "/logs"
)

func TestCommandParity(t *testing.T) {
	document, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	generated := make(map[string]cli.Operation)
	for _, op := range cli.Catalog() {
		if _, exists := generated[op.ID]; exists {
			t.Fatalf("duplicate generated operation %s", op.ID)
		}
		generated[op.ID] = op
	}
	root := cli.New(t.Context(), cli.Options{})
	matches := func(name, id string) bool {
		command, rest, err := root.Find(strings.Fields(name))
		return err == nil && len(rest) == 0 && command.CommandPath() == "codename "+name &&
			slices.Contains(strings.Split(command.Annotations["codename.operations"], ","), id)
	}
	for _, path := range document.Paths.Map() {
		for _, op := range path.Operations() {
			want := mapping(t, op)
			if got := generated[want.ID]; !reflect.DeepEqual(got, want) {
				t.Errorf("operation %s: got %+v, want %+v", want.ID, got, want)
			}
			delete(generated, want.ID)
			verifyCommands(t, matches, want)
		}
	}
	if len(generated) != 0 {
		t.Errorf("unregistered operations: %v", slices.Sorted(maps.Keys(generated)))
	}
}

func verifyCommands(t *testing.T, matches func(string, string) bool, op cli.Operation) {
	t.Helper()
	if op.Command == "" || op.Transport == "unix" {
		return
	}
	path, _, _ := strings.Cut(op.Command, " --")
	for _, name := range append([]string{path}, op.Aliases...) {
		if !matches(name, op.ID) {
			t.Errorf("missing Cobra mapping for %s via %q", op.ID, name)
		}
	}
}

func mapping(t *testing.T, op *openapi3.Operation) cli.Operation {
	t.Helper()
	var view cli.Operation
	value, err := json.Marshal(op.Extensions["x-codename-cli"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(value, &view); err != nil {
		t.Fatal(err)
	}
	view.ID = op.OperationID
	return view
}

type fakeContexts struct {
	active   string
	contexts map[string]cli.SavedContext
}

func (store *fakeContexts) Active(context.Context) (string, error) { return store.active, nil }

func (store *fakeContexts) Load(_ context.Context, name string) (cli.SavedContext, error) {
	saved, found := store.contexts[name]
	if !found {
		return cli.SavedContext{}, errors.New("synthetic missing context")
	}
	return saved, nil
}

func (store *fakeContexts) List(context.Context) ([]cli.SavedContext, error) {
	return slices.Collect(maps.Values(store.contexts)), nil
}

func (store *fakeContexts) Use(_ context.Context, name string) error {
	store.active = name
	return nil
}

func optionsFor(t *testing.T, handler http.HandlerFunc, env map[string]string) cli.Options {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	transport := server.Client()
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	env["CODENAME_SERVER"] = server.URL
	return cli.Options{
		Getenv: func(name string) string { return env[name] },
		NewClient: func(_ context.Context, connection cli.Connection) (client.ClientInterface, error) {
			if connection.Origin != server.URL {
				t.Errorf("unexpected origin: %q", connection.Origin)
			}
			return client.NewClient(connection.Origin, client.WithHTTPClient(transport), client.WithRequestEditorFn(
				func(_ context.Context, request *http.Request) error {
					request.Header.Set("Accept", connection.Accept)
					_ = connection.Credential.Reveal(func(value []byte) error {
						request.Header.Set("Authorization", "Bearer "+string(value))
						return nil
					})
					return nil
				},
			))
		},
	}
}

type result struct {
	status      int
	out, errout string
}

func invoke(t *testing.T, options cli.Options, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	options.Stdout, options.Stderr = &stdout, &stderr
	status := cli.Run(t.Context(), args, options)
	return result{status, stdout.String(), stderr.String()}
}

func requireStatus(t *testing.T, got result, status int) {
	t.Helper()
	if got.status != status {
		t.Fatalf("exit=%d want=%d stdout=%q stderr=%q", got.status, status, got.out, got.errout)
	}
}

func respond(w http.ResponseWriter, code int, data string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, data)
}

func TestAliasProjectionAndLanguage(t *testing.T) {
	env := map[string]string{"CODENAME_ORG": orgID, "CODENAME_PROJECT": projectID, "CODENAME_ENVIRONMENT": envID, "CODENAME_TOKEN": canary}
	const page = `{"items":[],"truncated":false,"cursor":"next"}`
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != appLogs || r.URL.Query().Get("limit") != "10" ||
			r.Header.Get("Accept") != "application/json" || r.Header.Get("Accept-Language") != "ko" ||
			r.Header.Get("Authorization") != "Bearer "+canary {
			t.Error("generated client request did not match the alias contract")
		}
		respond(w, 200, page)
	}, env)

	suffix := []string{appID, "--limit", "10", "--lang", "ko", "-o", "json"}
	canonical := invoke(t, options, append([]string{"app", "logs"}, suffix...)...)
	alias := invoke(t, options, append([]string{"logs"}, suffix...)...)
	requireStatus(t, canonical, 0)
	if alias != canonical || canonical.errout != "" || !jsonEqual(canonical.out, page) {
		t.Fatalf("canonical=%+v alias=%+v", canonical, alias)
	}
	table := invoke(t, options, "logs", appID, "--limit", "10", "--lang", "ko")
	requireStatus(t, table, 0)
	if !strings.Contains(table.out, "이름") || !strings.Contains(table.out, "next") {
		t.Errorf("Korean table did not retain page data: %q", table.out)
	}
}

func jsonEqual(left, right string) bool {
	var a, b any
	return json.Unmarshal([]byte(left), &a) == nil && json.Unmarshal([]byte(right), &b) == nil && reflect.DeepEqual(a, b)
}

func TestPublicExposureWarning(t *testing.T) {
	for language, risks := range map[string][]string{
		"en": {
			"throughput of one reserved Argon2id slot", "Administrator TOTP is required",
			"the owner may be unable to sign in through the public endpoint",
			"sharing a /64 share the same limit", "with a /53 or larger block",
			"Response timing differences remain", "behind a proxy may appear as one source and share the same limit",
		},
		"ko": {
			"예약한 Argon2id 1칸의 처리량", "관리자 TOTP 필수",
			"소유자가 공개 경로로 들어오지 못할 수 있다",
			"/64를 함께 쓰는 망의 사용자는 같은 한도를 나눈다", "/53 이상을 가진 공격자",
			"기존 응답 시간 차는 남는다", "프록시 뒤에서는 여러 사용자가 한 출처로 보여 한도를 나눈다",
		},
	} {
		t.Run(language, func(t *testing.T) {
			options := optionsFor(t, func(w http.ResponseWriter, _ *http.Request) {
				respond(w, http.StatusOK, `{"publicExposure":true}`)
			}, map[string]string{"CODENAME_TOKEN": canary})
			got := invoke(t, options, "status", "--lang", language, "-o", "json")
			requireStatus(t, got, 0)
			if !jsonEqual(got.out, `{"publicExposure":true}`) {
				t.Errorf("unexpected status output: %q", got.out)
			}
			for _, risk := range risks {
				if !strings.Contains(got.errout, risk) {
					t.Errorf("warning does not include %q: %q", risk, got.errout)
				}
			}
		})
	}
	t.Run("private", func(t *testing.T) {
		options := optionsFor(t, func(w http.ResponseWriter, _ *http.Request) {
			respond(w, http.StatusOK, `{"publicExposure":false}`)
		}, map[string]string{"CODENAME_TOKEN": canary})
		got := invoke(t, options, "status", "-o", "json")
		requireStatus(t, got, 0)
		if got.errout != "" {
			t.Errorf("private status emitted a warning: %q", got.errout)
		}
	})
}

func TestContextPrecedenceAndConflict(t *testing.T) {
	env := map[string]string{"CODENAME_TOKEN": canary}
	var requests atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+canary {
			t.Error("environment did not override the stored credential")
		}
		respond(w, 200, `{"publicExposure":true}`)
	}, env)
	store := &fakeContexts{active: "wrong", contexts: map[string]cli.SavedContext{
		"wrong": {Name: "wrong", Server: "https://different.example"},
		"right": {Name: "right", Server: env["CODENAME_SERVER"], Organization: orgID, Output: "json", CredentialRef: "protected-ref"},
	}}
	options.Contexts = store
	options.LoadCredential = func(context.Context, string) (secretvalue.Value, error) {
		t.Error("stored credential should not be loaded for an explicit environment token")
		return secretvalue.Value{}, errors.New(canary)
	}
	env["CODENAME_CONTEXT"] = "wrong"
	success := invoke(t, options, "status", "--context", "right")
	requireStatus(t, success, 0)
	if !jsonEqual(success.out, `{"publicExposure":true}`) || !strings.Contains(success.errout, "publicly exposed") {
		t.Errorf("missing public exposure status: %+v", success)
	}
	for _, args := range [][]string{
		{"status"},
		{"status", "--context", "right", "--server", "https://different.example"},
		{"status", "--context", "right", "--org", projectID},
		{"org", "show", projectID, "--context", "right"},
	} {
		conflict := invoke(t, options, append(args, "-o", "json")...)
		requireStatus(t, conflict, 2)
		if !strings.Contains(conflict.out, "E-CLI-001") || strings.Contains(conflict.out+conflict.errout, canary) {
			t.Errorf("unsafe conflict result: %+v", conflict)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("unexpected number of requests: %d", requests.Load())
	}
	use := invoke(t, options, "context", "use", "right", "-o", "json")
	requireStatus(t, use, 0)
	delete(env, "CODENAME_CONTEXT")
	show := invoke(t, options, "context", "show", "-o", "json")
	requireStatus(t, show, 0)
	if store.active != "right" || !jsonEqual(show.out, use.out) || strings.Contains(show.out, "protected-ref") {
		t.Errorf("unexpected active context: %+v", show)
	}
}

type forbiddenRead struct{ t *testing.T }

func (r forbiddenRead) Read([]byte) (int, error) {
	r.t.Error("CLI read stdin without explicit protected input")
	return 0, io.EOF
}

func TestNonInteractiveUsage(t *testing.T) {
	options := cli.Options{
		Stdin: forbiddenRead{t},
		Getenv: func(name string) string {
			return map[string]string{"CODENAME_NONINTERACTIVE": "1", "LANG": "ko_KR.UTF-8"}[name]
		},
		NewClient: func(context.Context, cli.Connection) (client.ClientInterface, error) {
			t.Error("network initialized before validating required input")
			return nil, errors.New(canary)
		},
	}
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{[]string{"logs", "--non-interactive"}, "--org-id"},
		{[]string{"spec", "validate", "--org", orgID, "--project", projectID, "--environment", envID}, "--from-stdin"},
		{[]string{"plan", "apply", appID, "--if-match", `"sha256:` + strings.Repeat("a", 64) + `"`}, "--yes"},
		{[]string{"secret", "set", "KEY", "--org", orgID, "--purpose", "runtime", "--base-generation", "0"}, "--from-stdin"},
	} {
		got := invoke(t, options, append(tc.args, "-o", "json")...)
		requireStatus(t, got, 2)
		if !strings.Contains(got.out, "E-CLI-001") || !strings.Contains(got.out, tc.flag) ||
			!strings.Contains(got.out, "필수") || got.errout != "" {
			t.Errorf("unexpected usage error: %+v", got)
		}
	}
}

func TestProblemExitAndCredentialSuppression(t *testing.T) {
	for _, tc := range []struct {
		code         string
		http, status int
	}{
		{"E-REQ-006", 422, 1}, {"E-REQ-001", 400, 2}, {"E-AUTH-003", 403, 3},
		{"E-RES-001", 404, 4}, {"E-PLAN-001", 412, 5}, {"E-APPROVAL-001", 403, 7},
		{"E-PLATFORM-002", 503, 9},
	} {
		t.Run(tc.code, func(t *testing.T) {
			options := optionsFor(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tc.http)
				_, _ = fmt.Fprintf(w, `{"code":%q,"status":%d,"title":%q,"detail":%q,"requestId":%q}`, tc.code, tc.http, canary, canary, requestID)
			}, map[string]string{"CODENAME_TOKEN": canary})
			for _, format := range []string{"json", "table"} {
				got := invoke(t, options, "status", "-o", format)
				requireStatus(t, got, tc.status)
				together := got.out + got.errout
				if strings.Contains(together, canary) || !strings.Contains(together, tc.code) || !strings.Contains(together, requestID) {
					t.Errorf("unsafe or incomplete Problem: %+v", got)
				}
			}
		})
	}
	options := optionsFor(t, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, 200, `{"publicExposure":false,"display":"`+canary+`"}`)
	}, map[string]string{"CODENAME_TOKEN": canary})
	got := invoke(t, options, "status", "-o", "json")
	requireStatus(t, got, 9)
	if strings.Contains(got.out+got.errout, canary) {
		t.Errorf("credential echoed in response: %+v", got)
	}
}

func TestStreamEmissionBeforeEOF(t *testing.T) {
	const heartbeat = `{"kind":"heartbeat","at":"2026-12-03T00:00:15Z"}`
	const end = `{"kind":"end","at":"2026-12-03T00:00:20Z","reason":"complete"}`
	firstLine := make(chan string, 2)
	out := streamWriter{lines: firstLine}
	env := map[string]string{"CODENAME_ORG": orgID, "CODENAME_PROJECT": projectID, "CODENAME_ENVIRONMENT": envID}
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != appLogs || r.URL.Query().Get("follow") != "true" || r.Header.Get("Accept") != "application/x-ndjson" {
			t.Error("bad NDJSON request")
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = fmt.Fprintln(w, heartbeat)
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
			return
		}
		select {
		case got := <-firstLine:
			if got != heartbeat+"\n" {
				t.Errorf("heartbeat was not streamed: %q", got)
			}
		case <-time.After(3 * time.Second):
			t.Error("heartbeat was buffered until EOF")
		}
		_, _ = fmt.Fprintln(w, end)
	}, env)
	options.Stdout = out
	status := cli.Run(t.Context(), []string{"logs", appID, "--follow", "-o", "ndjson"}, options)
	if status != 0 || len(firstLine) != 1 || <-firstLine != end+"\n" {
		t.Fatalf("unexpected streamed exit %d", status)
	}
}

type streamWriter struct{ lines chan<- string }

func (writer streamWriter) Write(data []byte) (int, error) {
	writer.lines <- string(data)
	return len(data), nil
}
