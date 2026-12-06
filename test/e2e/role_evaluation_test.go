//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
)

func TestE2E29(t *testing.T) {
	t.Run("RejectBuildBeforeDispatch", func(t *testing.T) {
		r := startR6Profile(t, false, "evaluation")
		assertEvaluationProfile(t, r.fullStack)
		r.registerGit(t)
		r.configureDeployment(t, false)
		app := r.declareGitApp(t, "evaluation-build", "https://github.com/"+r6Repo)
		r.enableGitWorker(t, false)
		path := r.environment + "/applications/" + app.String()
		var triggered string
		require(t, r.admin.QueryRow(t.Context(), `SELECT coalesce((SELECT id::text FROM codename.operations
WHERE org_id=$1 AND subject_id=$2 AND action='planAppDeploy' AND authority='github-trigger' AND finished_at IS NULL
ORDER BY created_at DESC LIMIT 1),'')`, r.org, app).Scan(&triggered))
		if triggered != "" {
			// A trigger may already have admitted the branch. Cancel it to exercise the explicit build request too.
			opPath := "/api/v1/operations/" + triggered
			var queued server.Operation
			decode(t, r.api.call(t, http.MethodGet, opPath, r.owner.session, nil, nil), http.StatusOK, "automatic build", &queued)
			cancel := r.planApply(t, opPath+"/cancel/plan", map[string]any{"baseGeneration": queued.Metadata.Generation})
			r.waitProductOperation(t, cancel.Metadata.Uid, server.OperationPhaseSucceeded)
			r.waitProductOperation(t, queued.Metadata.Uid, server.OperationPhaseCancelled)
			t.Log("평가 프로필에서 접수된 Git 트리거를 취소하고 별도 수동 빌드 요청을 검사함")
		}
		var value server.Application
		decode(t, r.api.call(t, http.MethodGet, path, r.owner.session, nil, nil), http.StatusOK, "evaluation application", &value)
		before := deploymentCounts(t, r.fullStack, app.String())
		input := map[string]any{"baseGeneration": value.Metadata.Generation,
			"git": map[string]any{"sourceSha": r6Commit, "buildPoolRef": r.pool}}
		reply := r.api.call(t, http.MethodPost, path+"/releases/plan", r.owner.session, input, idempotent())
		planStatus := reply.status
		if reply.status == http.StatusCreated {
			reply = r.apply(t, reply)
		}
		after := deploymentCounts(t, r.fullStack, app.String())
		if reply.status < 400 || reply.status >= 500 || before != [2]int{} || after != before || !bytes.Contains(reply.body, []byte("2 GiB")) {
			t.Fatalf("evaluation build was not rejected before dispatch with the 2 GiB requirement: plan HTTP %d, final HTTP %d, effects %v -> %v, response %s",
				planStatus, reply.status, before, after, redacted(reply.body))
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

func deploymentCounts(t *testing.T, s *fullStack, app string) [2]int {
	t.Helper()
	var counts [2]int
	require(t, s.admin.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM codename.operations WHERE org_id=$1 AND subject_id=$2 AND action='planAppDeploy'),
 (SELECT count(*) FROM codename.step_signing_intents i JOIN codename.operations o ON (o.org_id,o.id)=(i.org_id,i.operation_id)
  WHERE o.org_id=$1 AND o.subject_id=$2 AND i.authorized_action='RunBuild')`, s.org, app).Scan(&counts[0], &counts[1]))
	return counts
}
