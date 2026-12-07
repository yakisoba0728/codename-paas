//go:build linux && deploy && integration

package e2e

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestE2E29(t *testing.T) {
	observed := map[string]bool{}
	t.Run("RejectBuildBeforeDispatch", func(t *testing.T) {
		r := startR6Profile(t, false, "evaluation")
		assertEvaluationProfile(t, r.fullStack)
		r.registerGit(t)
		r.configureDeployment(t, false)
		app := r.declareGitApp(t, "evaluation-build", "https://github.com/"+r6Repo)
		r.startGitWorker(t, false)
		path := r.environment + "/applications/" + app.String()
		waitEvaluationGitPoll(t, r)
		var value server.Application
		decode(t, r.api.call(t, http.MethodGet, path, r.owner.session, nil, nil), http.StatusOK, "evaluation application", &value)
		before := deploymentCounts(t, r.fullStack, app.String())
		input := map[string]any{"baseGeneration": value.Metadata.Generation,
			"git": map[string]any{"sourceSha": r6Commit, "buildPoolRef": r.pool}}
		reply := r.api.call(t, http.MethodPost, path+"/releases/plan", r.owner.session, input, idempotent())
		after := deploymentCounts(t, r.fullStack, app.String())
		var problem server.Problem
		decode(t, reply, http.StatusUnprocessableEntity, "evaluation build plan", &problem)
		if problem.Code != string(errcode.RUN002) || !strings.Contains(problem.Detail, "2 GiB") || before != [3]int{} || after != before {
			t.Fatalf("evaluation build was not rejected before planning with the 2 GiB requirement: effects %v -> %v, response %s",
				before, after, redacted(reply.body))
		}
		ca, err := os.ReadFile(filepath.Join(r.dir, "api", "ca.pem"))
		require(t, err)
		observed["build"] = observeE2E29(t, "build", map[string]any{"origin": r.origin(), "ca": string(ca), "token": r.owner.session,
			"path": path + "/releases/plan", "body": input})
		if again := deploymentCounts(t, r.fullStack, app.String()); observed["build"] && again != before {
			t.Fatalf("the observer's build request left effects: %v -> %v", before, again)
		}
		assertRoleCanaries(t, r.fullStack)
	})
	t.Run("DeployPreparedOCI", func(t *testing.T) {
		r, edge, _, key := prepareRoutedProfile(t, "evaluation", 1)
		assertEvaluationProfile(t, r.stack)
		digest := r.installRoleImage(t, "evaluation", key)
		operation := r.releaseImage(t, digest)
		r.stack.waitProductOperation(t, operation.Metadata.Uid, server.OperationPhaseSucceeded)
		r.checkRouteGeneration(t, operation.Metadata.Uid)
		variant, _, status, err := edge.request(t.Context())
		require(t, err)
		if status != http.StatusOK || variant != "evaluation" {
			t.Fatalf("prepared OCI workload did not serve verified HTTPS: status=%d variant=%q", status, variant)
		}
		observed["oci"] = observeE2E29(t, "oci", map[string]any{"public": edge.public, "host": roleRouteHost,
			"ca": string(pemBlock("CERTIFICATE", r.stack.lab.ca.Raw)), "variant": "evaluation"})
		assertRoleCanaries(t, r.stack)
	})
	if os.Getenv("CN_TEST_E2E29_OBSERVER") != "" && !t.Failed() && (!observed["build"] || !observed["oci"]) {
		t.Fatalf("the external observer was configured but saw only %v", observed)
	}
	if os.Getenv("CN_TEST_E2E29_OBSERVER") == "" && !t.Failed() {
		t.Skip("여정 전제: 실제 1 GiB 평가 VM과 외부 관측기에서 동일 단언을 수행하는 드라이버 미연결")
	}
}

// observeE2E29 hands one assertion to the independent observer outside the evaluation VM. CN_TEST_E2E29_OBSERVER names
// a directory the observer reads over SSH: the test writes <name>.json and waits for the observer's <name>.verdict.
// Without the variable the journey runs its in-process assertions only and reports false.
func observeE2E29(t *testing.T, name string, request map[string]any) bool {
	t.Helper()
	dir := os.Getenv("CN_TEST_E2E29_OBSERVER")
	if dir == "" {
		return false
	}
	data, err := json.Marshal(request)
	require(t, err)
	staged := filepath.Join(dir, "."+name+".json")
	require(t, os.WriteFile(staged, data, 0o600))
	require(t, os.Rename(staged, filepath.Join(dir, name+".json")))
	verdictPath := filepath.Join(dir, name+".verdict")
	t.Cleanup(func() { _ = os.Remove(filepath.Join(dir, name+".json")) })
	deadline := time.Now().Add(10 * time.Minute)
	for {
		data, err = os.ReadFile(verdictPath)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatalf("no verdict from the external observer for %s: %v", name, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	var verdict struct {
		Passed bool   `json:"passed"`
		Reason string `json:"reason"`
	}
	require(t, json.Unmarshal(data, &verdict))
	if !verdict.Passed {
		t.Fatalf("the external observer rejected %s: %s", name, verdict.Reason)
	}
	return true
}

func assertEvaluationProfile(t *testing.T, s *fullStack) {
	t.Helper()
	var status server.AccessStatus
	decode(t, s.api.call(t, http.MethodGet, "/api/v1/access", s.owner.session, nil, nil), http.StatusOK, "evaluation profile", &status)
	if status.IsolationProfile != "evaluation" {
		t.Fatal("the fixture was not installed in evaluation mode")
	}
}

func waitEvaluationGitPoll(t *testing.T, r *r6Installation) {
	t.Helper()
	r.wait("the GitHub worker's completed evaluation lookup attempt", "worker", func() bool {
		var attempted bool
		require(t, r.admin.QueryRow(t.Context(), `SELECT
 EXISTS (SELECT FROM codename.trigger_observation_heads WHERE org_id=$1 AND source_id=$2 AND source_ref='refs/heads/main')
 AND EXISTS (SELECT FROM codename_queue.river_job WHERE kind='github.poll' AND attempt>0
             AND state IN ('completed','retryable','discarded'))`, r.org, r.source).Scan(&attempted))
		return attempted
	})
}

func deploymentCounts(t *testing.T, s *fullStack, app string) [3]int {
	t.Helper()
	var counts [3]int
	require(t, s.admin.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM codename.change_plans WHERE org_id=$1 AND subject_id=$2 AND action='planAppDeploy'),
 (SELECT count(*) FROM codename.operations WHERE org_id=$1 AND subject_id=$2 AND action='planAppDeploy'),
 (SELECT count(*) FROM codename.step_signing_intents i JOIN codename.operations o ON (o.org_id,o.id)=(i.org_id,i.operation_id)
  WHERE o.org_id=$1 AND o.subject_id=$2 AND i.authorized_action='RunBuild')`, s.org, app).Scan(&counts[0], &counts[1], &counts[2]))
	return counts
}
