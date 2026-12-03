package cli_test

import (
	"encoding/json"
	"fmt"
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
	if !strings.Contains(failure.out, "E-WORK-002") || !strings.Contains(failure.out, appID) || writes.Load() != 3 {
		t.Errorf("unexpected remote failure: %+v", failure)
	}
}

func operationJSON(phase string) string {
	return `{"metadata":{"uid":"` + appID + `"},"status":{"phase":"` + phase + `"}}`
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
		t.Fatalf("stdin 본문이 그대로 전달되지 않음: %q, %+v", received.Load(), got)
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
