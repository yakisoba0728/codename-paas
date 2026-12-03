package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/requestproof"
)

const stepUpOrigin = "https://cp.example.test"

var stepUpProof = strings.Repeat("p", 43)

// stepUpServer answers the requests that `codename plan apply` sends for one plan: the plan read, the step-up
// challenge and verification, and the apply, whose step-up proof header it records.
type stepUpServer struct {
	t       *testing.T
	plan    client.ChangePlan
	intents []client.StepUpIntent
	codes   []string
	applied []string
}

func (s *stepUpServer) Do(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		read, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		body = read
	}
	plan := "/api/v1/change-plans/" + s.plan.Metadata.Uid.String()
	status, reply := http.StatusOK, []byte(`{"proof":"`+stepUpProof+`","expiresAt":"2026-12-04T00:05:00Z"}`)
	switch r.Method + " " + r.URL.Path {
	case http.MethodGet + " " + plan:
		encoded, err := json.Marshal(s.plan)
		if err != nil {
			return nil, err
		}
		reply = encoded
	case http.MethodPost + " /api/v1/auth/step-up/challenge":
		var intent client.StepUpIntent
		if err := json.Unmarshal(body, &intent); err != nil {
			s.t.Errorf("step-up intent %s: %v", body, err)
		}
		s.intents = append(s.intents, intent)
		reply = []byte(`{"challengeId":"6b0c2a35-2b1c-4d3e-9f4a-0c1d2e3f4a5b","expiresAt":"2026-12-04T00:05:00Z"}`)
	case http.MethodPost + " /api/v1/auth/step-up/verify":
		var input client.StepUpProofInput
		if err := json.Unmarshal(body, &input); err != nil || input.Totp == nil {
			s.t.Errorf("step-up verification %s: %v", body, err)
		} else {
			s.codes = append(s.codes, *input.Totp)
		}
	case http.MethodPost + " " + plan + "/apply":
		s.applied = append(s.applied, r.Header.Get("Codename-Step-Up"))
		status, reply = http.StatusAccepted, []byte(`{"metadata":{"uid":"7c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"}}`)
	default:
		s.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(bytes.NewReader(reply))}, nil
}

// TestApplyStepUpConditionAsksForTOTP runs `codename plan apply` on a plan that the server marks as needing fresh
// MFA: the CLI asks the person for a TOTP once, proves the apply with it, bound to that plan, and sends the proof
// with the apply. It asks for nothing on an unmarked plan, and fails with E-AUTH-003 without asking or applying when
// it may not prompt.
func TestApplyStepUpConditionAsksForTOTP(t *testing.T) {
	marked := []client.Condition{{Type: "ApplyStepUpRequired", Status: "True", Reason: "ActionMFARequired"}}
	for _, tc := range []struct {
		name       string
		conditions []client.Condition
		flags      []string
		prompts    int
		codes      []string
		applied    []string
	}{
		{name: "Marked", conditions: marked, prompts: 1, codes: []string{"123456"}, applied: []string{stepUpProof}},
		{name: "Unmarked", conditions: []client.Condition{}, applied: []string{""}},
		{name: "NonInteractive", conditions: marked, flags: []string{"--non-interactive"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &stepUpServer{t: t, plan: stepUpPlan(tc.conditions)}
			prompts := 0
			var stdout bytes.Buffer
			args := append([]string{"plan", "apply", "--plan-id", server.plan.Metadata.Uid.String(),
				"--if-match", `"` + server.plan.Status.Digest + `"`, "--yes", "--no-wait", "--output", "json"}, tc.flags...)
			exit := cli.Run(t.Context(), args, cli.Options{Stdout: &stdout, CanPrompt: true,
				Getenv: func(key string) string {
					return map[string]string{"CODENAME_SERVER": stepUpOrigin, "CODENAME_TOKEN": "test-token"}[key]
				},
				NewClient: func(context.Context, cli.Connection) (client.ClientInterface, error) {
					return client.NewClient(stepUpOrigin, client.WithHTTPClient(server))
				},
				ReadTOTP: func(context.Context) (string, error) { prompts++; return "123456", nil },
			})
			if prompts != tc.prompts || !slices.Equal(server.codes, tc.codes) || !slices.Equal(server.applied, tc.applied) {
				t.Fatalf("exit %d after %d prompts, codes %v, proofs %q on apply: %s", exit, prompts, server.codes, server.applied, &stdout)
			}
			if failed := tc.applied == nil; failed != (exit != 0) || failed && !strings.Contains(stdout.String(), string(errcode.AUTH003)) {
				t.Fatalf("exit %d: %s", exit, &stdout)
			}
			requireApplyIntents(t, server.plan, server.intents, len(tc.codes))
		})
	}
}

func stepUpPlan(conditions []client.Condition) client.ChangePlan {
	org, project, environment := client.UID{1}, client.UID{2}, client.UID{3}
	return client.ChangePlan{
		Metadata: client.ScopedMetadata{Uid: client.UID{5}, Org: &org, Project: &project, Environment: &environment},
		Spec:     client.ChangePlanSpec{SubjectRef: client.SubjectRef{Uid: client.UID{4}}},
		Status: &client.ChangePlanStatus{Digest: "sha256:" + strings.Repeat("ab", 32), Risk: client.RiskChange,
			Conditions: conditions},
	}
}

// requireApplyIntents checks that each step-up the CLI started was for applying plan as reviewed.
func requireApplyIntents(t *testing.T, plan client.ChangePlan, intents []client.StepUpIntent, count int) {
	t.Helper()
	if len(intents) != count {
		t.Fatalf("%d step-up intents, want %d", len(intents), count)
	}
	digest, err := requestproof.ApplyDigest(plan.Status.Digest, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, intent := range intents {
		if intent.Operation != "applyChangePlan" || intent.RequestDigest == nil || *intent.RequestDigest != "sha256:"+digest.String() ||
			intent.TargetRef == nil || *intent.TargetRef != plan.Spec.SubjectRef.Uid || intent.OrgRef == nil || *intent.OrgRef != *plan.Metadata.Org ||
			intent.ProjectRef == nil || *intent.ProjectRef != *plan.Metadata.Project ||
			intent.EnvironmentRef == nil || *intent.EnvironmentRef != *plan.Metadata.Environment {
			t.Fatalf("the proof binds %+v", intent)
		}
	}
}
