package cli_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	tailnetPlanPath  = "/api/v1/organizations/" + orgID + "/servers/plan"
	tailnetClaimPath = "/api/v1/organizations/" + orgID + "/servers/" + projectID + "/tailnet-join"
	tailnetJoinKey   = "tskey-auth-synthetic-join-value"
	tailnetProof     = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
)

func TestServerAddTailnetJoinsOnlyAfterSuccessfulApply(t *testing.T) {
	for _, tc := range []struct {
		name, provider, phase string
		steps, exit           int
	}{
		{"tailscale", "tailscale", "Succeeded", 8, 0},
		{"failed registration", "tailscale", "Failed", 5, 8},
		{"byo", "byo", "Succeeded", 4, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exerciseTailnetApply(t, tc.provider, tc.phase, tc.steps, tc.exit)
		})
	}
}

func exerciseTailnetApply(t *testing.T, provider, phase string, steps, exit int) {
	t.Helper()
	fixture := &tailnetFixture{provider: provider, phase: phase}
	options := optionsFor(t, fixture.handler(t), map[string]string{"CODENAME_ORG": orgID})
	options.Stdin = strings.NewReader(`{"name":"test-server","baseGeneration":0,"spec":{"roles":["workload"],"network":{}}}`)
	dir := t.TempDir()
	totpFile := filepath.Join(dir, "totp")
	if err := os.WriteFile(totpFile, []byte("159273\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "join")
	args := []string{"server", "add", "--network", provider, "--yes", "--from-stdin", "--non-interactive", "-o", "json"}
	if provider == "tailscale" {
		args = append(args, "--join-totp-file", totpFile, "--join-key-file", output)
	}
	got := invoke(t, options, args...)
	requireStatus(t, got, exit)
	if fixture.calls.Load() != int32(steps) || strings.Contains(got.out+got.errout, tailnetJoinKey) ||
		strings.Contains(got.out+got.errout, tailnetProof) {
		t.Fatalf("unexpected call sequence or unsafe output, calls=%d %+v", fixture.calls.Load(), got)
	}
	if steps == 8 {
		checkJoinFile(t, dir)
	} else if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("failed or BYO operation left a join file: %v", err)
	}
}

func checkJoinFile(t *testing.T, dir string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile("join")
	if err != nil || string(data) != tailnetJoinKey+"\n" {
		t.Fatal("issued key was not delivered to the private file")
	}
	info, err := root.Stat("join")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("join key permissions must be 0600")
	}
}

type tailnetFixture struct {
	provider, phase string
	calls           atomic.Int32
}

func (fixture *tailnetFixture) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	digest := "sha256:" + strings.Repeat("a", 64)
	plan := fmt.Sprintf(`{"metadata":{"uid":%q,"org":%q},"spec":{"subjectRef":{"kind":"Server","uid":%q}},"status":{"risk":"sensitive","digest":%q}}`,
		appID, orgID, projectID, digest)
	return func(w http.ResponseWriter, r *http.Request) {
		expected := []string{tailnetPlanPath, planPath + "/apply", operationPath + "/stream", operationPath,
			"/api/v1/auth/step-up/challenge", "/api/v1/auth/step-up/verify", tailnetClaimPath}
		if fixture.provider == "tailscale" {
			expected = append([]string{"/api/v1/access"}, expected...)
		}
		call := int(fixture.calls.Add(1)) - 1
		if call >= len(expected) || expected[call] != r.URL.Path {
			t.Errorf("request %d took unexpected path %q", call, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/api/v1/access":
			advertiseTailnet(w)
		case tailnetPlanPath:
			fixture.plan(t, w, r, plan)
		case planPath + "/apply":
			respond(w, 202, operationJSON("Queued"))
		case operationPath + "/stream":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = fmt.Fprintln(w, `{"kind":"end","at":"2026-12-03T00:00:20Z","reason":"complete"}`)
		case operationPath:
			respond(w, 200, tailnetOperationJSON(fixture.phase))
		default:
			tailnetMFA(t, w, r)
		}
	}
}

func (fixture *tailnetFixture) plan(t *testing.T, w http.ResponseWriter, r *http.Request, data string) {
	t.Helper()
	var request struct {
		Spec struct {
			Network struct{ Provider string }
		}
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil || request.Spec.Network.Provider != fixture.provider {
		t.Error("network flag did not set the plan provider")
	}
	respond(w, 201, data)
}

func tailnetOperationJSON(phase string) string {
	return fmt.Sprintf(`{"metadata":{"uid":%q,"org":%q},"spec":{"subjectRef":{"kind":"Server","uid":%q},"type":"planServerAdd"},"status":{"phase":%q}}`,
		appID, orgID, projectID, phase)
}

func tailnetMFA(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	var input map[string]string
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		t.Errorf("invalid Tailnet request: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	expires := strconv.Quote(time.Now().Add(time.Hour).Format(time.RFC3339))
	switch r.URL.Path {
	case "/api/v1/auth/step-up/challenge":
		raw, _ := hex.DecodeString(strings.ReplaceAll(appID, "-", ""))
		digest := sha256.Sum256(append([]byte("codename/tailnet-join-claim/v1/"), raw...))
		if input["operation"] != "issueTailnetJoin" || input["orgRef"] != orgID || input["targetRef"] != projectID ||
			input["requestDigest"] != "sha256:"+hex.EncodeToString(digest[:]) {
			t.Error("MFA challenge did not bind the Tailnet registration operation")
		}
		respond(w, 200, `{"challengeId":"`+requestID+`","expiresAt":`+expires+`}`)
	case "/api/v1/auth/step-up/verify":
		if input["challengeId"] != requestID || input["totp"] != "159273" {
			t.Error("wrong MFA proof input")
		}
		respond(w, 200, `{"proof":"`+tailnetProof+`","expiresAt":`+expires+`}`)
	case tailnetClaimPath:
		if input["operationRef"] != appID || r.Header.Get("Codename-Step-Up") != tailnetProof || r.Header.Get("Idempotency-Key") == "" {
			t.Error("claim must carry the reviewed operation and fresh proof")
		}
		respond(w, 201, `{"authKey":"`+tailnetJoinKey+`","expiresAt":`+expires+`}`)
	}
}

func TestServerAddTailnetCanResumeAnApprovedRegistration(t *testing.T) {
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		if call == 1 {
			advertiseTailnet(w)
			return
		}
		if call == 2 {
			if r.Method != "GET" || r.URL.Path != operationPath {
				t.Error("resume must read the existing registration first")
			}
			respond(w, 200, tailnetOperationJSON("Succeeded"))
			return
		}
		if r.URL.Path != "/api/v1/auth/step-up/challenge" && r.URL.Path != "/api/v1/auth/step-up/verify" && r.URL.Path != tailnetClaimPath {
			t.Errorf("resume unexpectedly called %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		tailnetMFA(t, w, r)
	}, map[string]string{"CODENAME_ORG": orgID})
	dir := t.TempDir()
	totpFile := filepath.Join(dir, "totp")
	if err := os.WriteFile(totpFile, []byte("159273"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := invoke(t, options, "server", "add", "--network", "tailscale", "--server-id", projectID, "--join-operation", appID,
		"--non-interactive", "--join-totp-file", totpFile, "--join-key-file", filepath.Join(dir, "join"), "-o", "json")
	requireStatus(t, got, 0)
	if calls.Load() != 5 || strings.Contains(got.out+got.errout, tailnetJoinKey) {
		t.Fatalf("unexpected resume result: %+v", got)
	}
	checkJoinFile(t, dir)
}

func advertiseTailnet(w http.ResponseWriter) {
	w.Header().Set("Codename-Tailnet-Join", "1")
	respond(w, 200, `{}`)
}

func TestTailnetPreflightStopsBeforeRegistrationWhenClaimUnavailable(t *testing.T) {
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/access" || r.Method != "GET" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		respond(w, 200, `{}`)
	}, map[string]string{"CODENAME_ORG": orgID})
	options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
	got := invoke(t, options, "server", "add", "--from-stdin", "--yes", "--no-wait")
	requireStatus(t, got, 2)
	if calls.Load() != 1 {
		t.Fatalf("expected only a capability check, got %d requests", calls.Load())
	}
}

func TestTailnetResumeRejectsPendingAndWrongScopeBeforeMFA(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		exit       int
	}{
		{"pending", tailnetOperationJSON("Queued"), 6},
		{"wrong server", strings.Replace(tailnetOperationJSON("Succeeded"), projectID, envID, 1), 2},
		{"wrong organization", strings.Replace(tailnetOperationJSON("Succeeded"), orgID, envID, 1), 2},
		{"wrong type", strings.Replace(tailnetOperationJSON("Succeeded"), "planServerAdd", "planServerEdit", 1), 2},
	} {
		t.Run(tc.name, func(t *testing.T) { exerciseRejectedTailnetResume(t, tc.data, tc.exit) })
	}
}

func exerciseRejectedTailnetResume(t *testing.T, data string, exit int) {
	t.Helper()
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/api/v1/access":
			advertiseTailnet(w)
		case operationPath:
			respond(w, 200, data)
		default:
			t.Errorf("unexpected request before scope validation: %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}, map[string]string{"CODENAME_ORG": orgID})
	dir := t.TempDir()
	totp := filepath.Join(dir, "totp")
	if err := os.WriteFile(totp, []byte("159273"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := invoke(t, options, "server", "add", "--network", "tailscale", "--join-operation", appID, "--server-id", projectID,
		"--non-interactive", "--join-totp-file", totp, "--join-key-file", filepath.Join(dir, "join"))
	requireStatus(t, got, exit)
	if calls.Load() != 2 {
		t.Fatalf("resume contacted more than two endpoints: %d", calls.Load())
	}
}

func TestTailnetNoninteractiveRequiresTOTPFileBeforeApply(t *testing.T) {
	fixture := &tailnetFixture{provider: "tailscale", phase: "Succeeded"}
	options := optionsFor(t, fixture.handler(t), map[string]string{"CODENAME_ORG": orgID})
	options.ReadJoinTOTP = func(context.Context) (string, error) { t.Error("noninteractive prompt invoked"); return "159273", nil }
	options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
	got := invoke(t, options, "server", "add", "--from-stdin", "--yes", "--non-interactive", "--join-key-file", filepath.Join(t.TempDir(), "join"))
	requireStatus(t, got, 2)
	if fixture.calls.Load() != 2 {
		t.Fatalf("apply reached: %d calls", fixture.calls.Load())
	}
}

func TestTailnetInvalidIssuedKeyIsNotWritten(t *testing.T) {
	fixture := &tailnetFixture{provider: "tailscale", phase: "Succeeded"}
	next := fixture.handler(t)
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tailnetClaimPath {
			fixture.calls.Add(1)
			respond(w, 201, `{"authKey":"invalid","expiresAt":"2030-01-01T00:00:00Z"}`)
			return
		}
		next(w, r)
	}, map[string]string{"CODENAME_ORG": orgID})
	options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
	dir := t.TempDir()
	totp := filepath.Join(dir, "totp")
	if err := os.WriteFile(totp, []byte("159273"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "join")
	got := invoke(t, options, "server", "add", "--from-stdin", "--yes", "--non-interactive", "--join-key-file", path, "--join-totp-file", totp)
	requireStatus(t, got, 9)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("invalid key output persisted: %v", err)
	}
}
