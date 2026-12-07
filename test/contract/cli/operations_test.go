package cli_test

import (
	"encoding/json"
	"fmt"
	"github.com/codename-dev/codename/internal/client/cli"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const planPath = "/api/v1/change-plans/" + appID
const operationPath = "/api/v1/operations/" + appID

func TestPlanApplyAndTerminalState(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	var writes atomic.Int32
	var terminal atomic.Value
	terminal.Store("Succeeded")
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case planPath:
			respond(w, 200, `{"metadata":{"uid":"`+appID+`"},"status":{"risk":"change","digest":"`+digest+`"}}`)
		case planPath + "/apply":
			writes.Add(1)
			if r.Method != "POST" || r.Header.Get("If-Match") != `"`+digest+`"` ||
				r.Header.Get("Idempotency-Key") != "synthetic-known-key" {
				t.Error("apply did not preserve its reviewed digest and request key")
			}
			respond(w, 202, operationJSON("Queued"))
		case operationPath + "/stream":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = fmt.Fprintln(w, `{"kind":"end","at":"2026-12-03T00:00:20Z","reason":"complete"}`)
		case operationPath:
			respond(w, 200, operationJSON(terminal.Load().(string)))
		default:
			t.Error("unexpected apply request")
			w.WriteHeader(500)
		}
	}, map[string]string{})
	args := []string{"plan", "apply", appID, "--if-match", `"` + digest + `"`, "--yes", "--idempotency-key", "synthetic-known-key", "-o", "json"}

	accepted := invoke(t, options, append(args, "--no-wait")...)
	requireStatus(t, accepted, 0)
	if !jsonEqual(accepted.out, operationJSON("Queued")) {
		t.Errorf("no-wait did not return the acceptance: %+v", accepted)
	}
	success := invoke(t, options, args...)
	requireStatus(t, success, 0)
	if !jsonEqual(success.out, operationJSON("Succeeded")) {
		t.Errorf("wait did not return final operation: %+v", success)
	}
	terminal.Store("Failed")
	failure := invoke(t, options, args...)
	requireStatus(t, failure, 8)
	// R-1 (wave3 residuals): a Failed operation without a problem body has no
	// code to show; -o json prints the terminal Operation as received.
	if !jsonEqual(failure.out, operationJSON("Failed")) || strings.Contains(failure.out, "E-WORK-002") || writes.Load() != 3 {
		t.Errorf("unexpected remote failure: %+v", failure)
	}
}

func operationJSON(phase string) string {
	return `{"metadata":{"uid":"` + appID + `"},"status":{"phase":"` + phase + `"}}`
}

func TestWaitReturnsRegisteredFailureCode(t *testing.T) {
	for _, tc := range []struct {
		code, want string
		exit       int
	}{
		{"E-BUILD-001", "E-BUILD-001", 1},
		{"E-BUILD-002", "E-BUILD-002", 1},
		{"E-RUN-002", "E-RUN-002", 1},
		{"", "no code", 8},
		{"E-UNKNOWN-001", "E-UNKNOWN-001", 8},
	} {
		t.Run(tc.want+"_"+tc.code, func(t *testing.T) {
			options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case operationPath + "/stream":
					w.Header().Set("Content-Type", "application/x-ndjson")
					_, _ = fmt.Fprintln(w, `{"kind":"end","at":"2026-12-03T00:00:20Z","reason":"complete"}`)
				case operationPath:
					body := operationJSON("Failed")
					if tc.code != "" {
						body = strings.TrimSuffix(body, "}}") + `,"problem":{"code":` + fmt.Sprintf("%q", tc.code) + `}}}`
					}
					respond(w, 200, body)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}, map[string]string{})
			result := invoke(t, options, "operation", "wait", appID, "-o", "json")
			requireStatus(t, result, tc.exit)
			if !strings.Contains(result.errout, tc.want) || !strings.Contains(result.errout, appID) {
				t.Fatalf("wait result = %+v", result)
			}
		})
	}
}

// R-1 (wave3 residuals): the human card of a Failed operation without a
// problem body shows "no code" in the code's place, the operation, its last
// step and failure class, and points at operation get. It never claims the
// result is unknown (E-WORK-002), and the exit stays 8.
func TestWaitShowsAFailureWithoutCode(t *testing.T) {
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case operationPath + "/stream":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = fmt.Fprintln(w, `{"kind":"end","at":"2026-12-03T00:00:20Z","reason":"complete"}`)
		case operationPath:
			respond(w, 200, `{"metadata":{"uid":"`+appID+`"},"status":{"phase":"Failed","step":2,"failureClass":"user_health"}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}, map[string]string{})
	result := invoke(t, options, "operation", "wait", appID)
	requireStatus(t, result, 8)
	for _, want := range []string{"no code", appID, "codename operation get " + appID, "user_health", "2"} {
		if !strings.Contains(result.errout, want) {
			t.Errorf("failure card lacks %q: %+v", want, result)
		}
	}
	if strings.Contains(result.errout, "E-WORK-002") {
		t.Errorf("a failure without code was shown as a result unknown: %+v", result)
	}
}

func TestWaitTimeoutPreservesOperation(t *testing.T) {
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != operationPath+"/stream" || r.Method != "GET" {
			t.Error("the timed out CLI request should only read the stream")
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		<-r.Context().Done()
	}, map[string]string{})
	result := invoke(t, options, "operation", "wait", appID, "--timeout", "100ms", "-o", "json")
	requireStatus(t, result, 6)
	if !strings.Contains(result.out, appID) || !strings.Contains(result.out, "E-CLI-002") {
		t.Errorf("missing timeout tracking details: %+v", result)
	}
}

func TestSecretReadsCompleteStdin(t *testing.T) {
	const value = "synthetic-stdin-secret\n"
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/organizations/"+orgID+"/secret-refs/value/plan" || r.Method != "POST" {
			t.Error("secret flag invoked the wrong route")
		}
		var body struct {
			Key, Value string
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Key != "MY_KEY" || body.Value != value {
			t.Error("secret input was incomplete")
		}
		encoded, _ := json.Marshal(value)
		respond(w, 201, `{"detail":`+string(encoded)+`}`)
	}, map[string]string{"CODENAME_ORG": orgID, "CODENAME_TOKEN": canary})
	options.Stdin = strings.NewReader(value)
	args := []string{"secret", "set", "MY_KEY", "--from-stdin", "--purpose", "runtime", "--base-generation", "0", "-o", "json"}
	got := invoke(t, options, args...)
	requireStatus(t, got, 9)
	if strings.Contains(got.out+got.errout, strings.TrimSpace(value)) || strings.Contains(got.out+got.errout, canary) {
		t.Errorf("secret echoed in CLI diagnostics: %+v", got)
	}
	options.Stdin = strings.NewReader("")
	requireStatus(t, invoke(t, options, args...), 2)
}

func TestDiffExitCode(t *testing.T) {
	env := map[string]string{"CODENAME_ORG": orgID, "CODENAME_PROJECT": projectID, "CODENAME_ENVIRONMENT": envID}
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/spec/diff") || r.Method != "POST" {
			t.Error("unexpected diff request")
		}
		respond(w, 200, `{"baseGenerations":{},"diff":[{"change":"add","path":"/spec"}]}`)
	}, env)
	options.Stdin = strings.NewReader(`{"documents":[]}`)
	got := invoke(t, options, "spec", "diff", "--from-stdin", "--exit-code", "-o", "yaml")
	requireStatus(t, got, 10)
	if !strings.Contains(got.out, "baseGenerations") || got.errout != "" {
		t.Errorf("diff omitted YAML result: %+v", got)
	}
}

func TestStreamRevocationAndTruncation(t *testing.T) {
	for _, tc := range []struct {
		name, end, code string
		status          int
	}{
		{"revoked", `{"kind":"end","at":"2026-12-03T00:00:20Z","reason":"revoked"}` + "\n", "E-STREAM-002", 3},
		{"truncated", `{"kind":"heartbeat","at":"2026-12-03T00:00:20Z"}`, "E-PLATFORM-002", 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"CODENAME_ORG": orgID, "CODENAME_PROJECT": projectID, "CODENAME_ENVIRONMENT": envID}
			options := optionsFor(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/x-ndjson")
				_, _ = io.WriteString(w, tc.end)
			}, env)
			got := invoke(t, options, "logs", appID, "-o", "ndjson")
			requireStatus(t, got, tc.status)
			if !strings.Contains(got.errout, tc.code) {
				t.Errorf("missing stream error: %+v", got)
			}
			if tc.name == "truncated" && got.out != "" {
				t.Errorf("CLI emitted a record without LF: %+v", got)
			}
		})
	}
}

func TestDestructiveConfirmationUsesReviewedName(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, subject string
		flags         []string
		writes        int32
	}{
		{"missing", "test-app", nil, 0},
		{"yes is insufficient", "test-app", []string{"--yes"}, 0},
		{"case mismatch", "test-app", []string{"--confirm", "Test-app"}, 0},
		{"missing reviewed name", "", []string{"--confirm", "test-app"}, 0},
		{"exact name", "test-app", []string{"--confirm", "test-app"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
				respondDestructiveReview(t, w, r, tc.subject, digest, &writes)
			}, map[string]string{"CODENAME_NONINTERACTIVE": "1"})
			args := []string{"plan", "apply", appID, "--if-match", `"` + digest + `"`, "--no-wait", "-o", "json"}
			got := invoke(t, options, append(args, tc.flags...)...)
			if tc.writes == 0 {
				requireStatus(t, got, 2)
				if !strings.Contains(got.out, "E-CLI-001") {
					t.Fatalf("invalid confirmation response: %+v", got)
				}
			} else {
				requireStatus(t, got, 0)
			}
			if writes.Load() != tc.writes {
				t.Fatalf("apply requests = %d, want %d", writes.Load(), tc.writes)
			}
		})
	}
}

func respondDestructiveReview(t *testing.T, w http.ResponseWriter, r *http.Request, subject, digest string, writes *atomic.Int32) {
	t.Helper()
	switch r.URL.Path {
	case planPath:
		status := `"risk":"destructive","digest":"` + digest + `"`
		if subject != "" {
			status += `,"subjectName":"` + subject + `"`
		}
		respond(w, 200, `{"metadata":{"uid":"`+appID+`"},"spec":{"subjectRef":{"kind":"Operation","uid":"`+appID+`"}},"status":{`+status+`}}`)
	case planPath + "/apply":
		writes.Add(1)
		if r.Method != "POST" || r.Header.Get("If-Match") != `"`+digest+`"` {
			t.Error("apply did not carry the reviewed plan digest")
		}
		respond(w, 202, operationJSON("Queued"))
	default:
		t.Errorf("unexpected request: %s", r.URL.Path)
		w.WriteHeader(500)
	}
}

func TestDestructivePlanCommandOrdersRequests(t *testing.T) {
	const deletePost = "/api/v1/organizations/" + orgID + "/projects/" + projectID + "/environments/" + envID + "/applications/" + appID + "/delete/plan"
	digest := "sha256:" + strings.Repeat("b", 64)
	var planRequests, applyRequests atomic.Int32
	var applyKey atomic.Value
	plan := `{"metadata":{"uid":"` + appID + `"},"status":{"digest":"` + digest + `","risk":"destructive","subjectName":"my-app","diff":[]}}`
	env := map[string]string{"CODENAME_ORG": orgID, "CODENAME_PROJECT": projectID, "CODENAME_ENVIRONMENT": envID}
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case deletePost:
			planRequests.Add(1)
			if r.Method != "POST" || r.Header.Get("Idempotency-Key") != "same-plan-request" {
				t.Error("plan request missing idempotency key")
			}
			respond(w, 201, plan)
		case planPath + "/apply":
			applyRequests.Add(1)
			checkInlineApply(t, r, digest, &applyKey)
			respond(w, 202, operationJSON("Queued"))
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}, env)
	args := []string{"app", "delete", appID, "--idempotency-key", "same-plan-request", "--from-stdin", "--no-wait", "-o", "json"}
	run := func(extra ...string) result {
		options.Stdin = strings.NewReader(`{"baseGeneration":1}`)
		return invoke(t, options, append(args, extra...)...)
	}
	dryRun := run("--dry-run")
	requireStatus(t, dryRun, 0)
	if !jsonEqual(dryRun.out, plan) || applyRequests.Load() != 0 {
		t.Fatalf("dry run result: %+v", dryRun)
	}
	requireStatus(t, run("--confirm", "wrong"), 2)
	if applyRequests.Load() != 0 {
		t.Fatal("mismatched target invoked apply")
	}
	for range 2 {
		got := run("--confirm", "my-app")
		requireStatus(t, got, 0)
		if got.errout != "" || !jsonEqual(got.out, operationJSON("Queued")) {
			t.Fatalf("stdout did not contain a single acceptance: %+v", got)
		}
	}
	if planRequests.Load() != 4 || applyRequests.Load() != 2 {
		t.Fatalf("plan calls=%d, apply calls=%d", planRequests.Load(), applyRequests.Load())
	}
}

func checkInlineApply(t *testing.T, r *http.Request, digest string, applyKey *atomic.Value) {
	t.Helper()
	key := r.Header.Get("Idempotency-Key")
	if r.Method != "POST" || r.Header.Get("If-Match") != `"`+digest+`"` || key == "" || key == "same-plan-request" {
		t.Error("apply request missing digest or distinct idempotency key")
	}
	if previous := applyKey.Swap(key); previous != nil && previous != key {
		t.Error("apply changed its idempotency key on retry")
	}
}

func TestRequestBodyIsForwardedVerbatim(t *testing.T) {
	const input = `{"unknownField":true}`
	var received atomic.Value
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received.Store(string(body))
		respond(w, 422, `{"type":"about:blank","title":"invalid","status":422,"code":"E-REQ-006","requestId":"`+requestID+`","retryable":false}`)
	}, map[string]string{})
	options.Stdin = strings.NewReader(input)
	got := invoke(t, options, "app", "delete", "--org-id", orgID, "--project-id", projectID, "--environment-id", envID,
		"--app-id", appID, "--from-stdin", "-o", "json")
	if got.status == 0 || received.Load() != input {
		t.Fatalf("[mutation assertion] stdin 본문이 그대로 전달되지 않음: %q, %+v", received.Load(), got)
	}
}

func TestAIDisableKillSwitch(t *testing.T) {
	const input, output = `{"baseGeneration":3}`, `{"disabled":true,"policyGeneration":4}`
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/api/v1/organizations/"+orgID+"/ai/disable" || string(body) != input ||
			r.Header.Get("Idempotency-Key") != "synthetic-kill-switch" || r.Header.Get("Codename-Step-Up") != "" {
			t.Errorf("킬 스위치 요청: %s %s %q", r.Method, r.URL.Path, body)
		}
		calls.Add(1)
		respond(w, 200, output)
	}, map[string]string{})
	options.Stdin = strings.NewReader(input)
	got := invoke(t, options, "ai", "disable", "--org-id", orgID, "--from-stdin", "--idempotency-key", "synthetic-kill-switch", "-o", "json")
	requireStatus(t, got, 0)
	if !jsonEqual(got.out, output) || calls.Load() != 1 {
		t.Fatalf("킬 스위치 결과: %+v", got)
	}
}

func TestAIPlanDoesNotApplyEvenWithYes(t *testing.T) {
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) != 1 || !strings.HasSuffix(r.URL.Path, "/servers/plan") {
			t.Errorf("unexpected AI request: %s", r.URL.Path)
		}
		digest := "sha256:" + strings.Repeat("a", 64)
		respond(w, 201, `{"metadata":{"uid":"`+appID+`"},"status":{"risk":"change","digest":"`+digest+`"}}`)
	}, map[string]string{"CODENAME_ORG": orgID, "CODENAME_TOKEN": "cdn_ai_synthetic-test"})
	options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"byo"}}}`)
	got := invoke(t, options, "server", "add", "--yes", "--no-wait", "--from-stdin", "-o", "json")
	requireStatus(t, got, 0)
	if calls.Load() != 1 || !strings.Contains(got.out, "sha256:") {
		t.Fatalf("missing plan-only result: %+v", got)
	}
}

func TestReviewShowsScopeAndSanitizesTerminalOutput(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != planPath {
			t.Errorf("unexpected write or route: %s", r.URL.Path)
		}
		respond(w, 200, `{"metadata":{"uid":"`+appID+`","org":"`+orgID+`","project":"`+projectID+`","environment":"`+envID+`"},"spec":{"subjectRef":{"kind":"Application","uid":"`+appID+`"}},"status":{"risk":"change","irreversible":true,"digest":"`+digest+`","diff":[{"change":"modify","path":"/spec/\u001b[2Ksafe"}]}}`)
	}, map[string]string{"CODENAME_ORG": orgID})
	got := invoke(t, options, "plan", "apply", appID, "--yes", "--no-wait", "--if-match", `"`+digest+`"`)
	requireStatus(t, got, 2)
	for _, part := range []string{orgID, projectID, envID, options.Getenv("CODENAME_SERVER"), "Application"} {
		if !strings.Contains(got.errout, part) {
			t.Errorf("review omitted %s", part)
		}
	}
	if strings.ContainsRune(got.errout, '\x1b') {
		t.Fatal("review emitted an escape character")
	}
}

func TestServerRemoveReviewUsesOnlyOrganizationPlanScope(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/organizations/" + orgID + "/servers/" + appID + "/remove/plan":
			respond(w, 201, `{"metadata":{"uid":"`+appID+`","org":"`+orgID+`"},"spec":{"subjectRef":{"kind":"Server","uid":"`+appID+`"}},"status":{"risk":"destructive","irreversible":true,"subjectName":"node-1","digest":"`+digest+`"}}`)
		case planPath + "/apply":
			respond(w, 202, operationJSON("Queued"))
		default:
			t.Errorf("unexpected URL: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, map[string]string{})
	options.Contexts = &fakeContexts{active: "team", contexts: map[string]cli.SavedContext{
		"team": {Name: "team", Server: options.Getenv("CODENAME_SERVER"), Organization: orgID, Project: projectID, Environment: envID},
	}}
	options.Stdin = strings.NewReader(`{"baseGeneration":1}`)
	got := invoke(t, options, "server", "remove", appID, "--from-stdin", "--no-wait", "--confirm", "node-1", "--lang=en")
	requireStatus(t, got, 0)
	if !strings.Contains(got.errout, "Organization "+orgID) || strings.Contains(got.errout, projectID) || strings.Contains(got.errout, envID) {
		t.Fatalf("review showed a scope outside the plan: %q", got.errout)
	}
}
