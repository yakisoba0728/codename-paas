//go:build linux && deploy && integration

package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestE2E29(t *testing.T) {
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
		assertRoleCanaries(t, r.stack)
	})
	if !t.Failed() {
		t.Skip("여정 전제: 실제 1 GiB 평가 VM과 외부 관측기에서 동일 단언을 수행하는 드라이버 미연결")
	}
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
