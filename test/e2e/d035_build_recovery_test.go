//go:build linux && integration

package e2e

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/containerd/errdefs"
	"github.com/moby/moby/client"
)

func TestD035BuilderRecoveryProduct(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("requires isolated DinD, rootless BuildKit and PostgreSQL")
	}
	t.Setenv("CODENAME_E2E_R6_SLOW_BUILD", "1")
	r := startR6Installation(t, true)
	r.registerGit(t)
	r.configureDeployment(t, true)
	r.startEnrolledBuilder(t)
	app := r.declareGitApp(t, "d035-build-recovery", "https://github.com/"+r6Repo)
	r.enableGitWorker(t, false)

	const role = "r6-builder-agent"
	var operation string
	defer func() {
		if t.Failed() && operation != "" {
			var receipts string
			if err := r.admin.QueryRow(r.ctx, `SELECT coalesce(string_agg(step_no::text||':'||phase||':'||coalesce(result_code,''),',' ORDER BY committed_at),'')
FROM codename.work_receipts WHERE operation_id=$1`, operation).Scan(&receipts); err == nil {
				t.Logf("RunBuild operation %s receipts: %s", operation, receipts)
			}
		}
	}()
	r.wait("RunBuild Accepted", "worker", func() bool {
		return r.admin.QueryRow(r.ctx, `
SELECT w.operation_id::text FROM codename.work_receipts w
JOIN codename.operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
JOIN codename.step_signing_intents i ON (i.org_id,i.operation_id,i.step_no,i.sequence_no)=(w.org_id,w.operation_id,w.step_no,w.sequence_no)
WHERE o.subject_id=$1 AND o.authority='github-trigger' AND i.authorized_action='RunBuild' AND w.phase='Accepted'`, app).Scan(&operation) == nil
	})
	inner, err := client.New(client.WithHost("unix://" + r.peers.builderSocket))
	require(t, err)
	t.Cleanup(func() { require(t, inner.Close()) })
	r.wait("the running Dockerfile instruction", role, func() bool {
		containers, err := inner.ContainerList(r.ctx, client.ContainerListOptions{})
		require(t, err)
		for _, node := range containers.Items {
			if node.Labels["codename.build"] == "" || !strings.Contains(node.Command, "buildkitd") {
				continue
			}
			report, err := inner.ContainerTop(r.ctx, node.ID, client.ContainerTopOptions{})
			if errdefs.IsNotFound(err) || errdefs.IsConflict(err) {
				continue
			}
			require(t, err)
			for _, process := range report.Processes {
				if strings.Contains(strings.Join(process, " "), "/bin/busybox sleep 20") {
					return true
				}
			}
		}
		return false
	})
	_, err = r.engine.ContainerKill(r.ctx, r.container(role), client.ContainerKillOptions{Signal: "KILL"})
	require(t, err)
	r.assertD035BuildEffects(t, app, operation, 0)
	_, err = r.engine.ContainerStart(r.ctx, r.container(role), client.ContainerStartOptions{})
	require(t, err)

	r.wait("the interrupted RunBuild's Completed/E-RUN-002 receipt", role, func() bool {
		var count int
		require(t, r.admin.QueryRow(r.ctx, `
SELECT count(*) FROM codename.builder_terminal_receipts b
JOIN codename.work_receipts w USING (org_id,operation_id,step_no,sequence_no,phase)
WHERE b.operation_id=$1 AND b.step_no=$2 AND b.phase='Completed' AND w.result_code='E-RUN-002'`, operation, work.BuildStepStart).Scan(&count))
		return count == 1
	})
	r.assertD035BuildEffects(t, app, operation, 0)
	t.Logf("interrupted RunBuild %s closed with Completed/E-RUN-002", operation)
	wait, cancel := context.WithTimeout(r.ctx, work.BuildRetryDelay+2*time.Minute)
	defer cancel()
	for {
		var phase, reason string
		require(t, r.admin.QueryRow(wait, "SELECT phase::text, coalesce(reason,'') FROM codename.operations WHERE id=$1", operation).Scan(&phase, &reason))
		switch phase {
		case "Succeeded":
			r.assertD035BuildEffects(t, app, operation, 1)
			var completed int
			require(t, r.admin.QueryRow(r.ctx, `
SELECT count(*) FROM codename.work_receipts w JOIN codename.step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE w.operation_id=$1 AND w.step_no=$2 AND i.authorized_action='RunBuild' AND w.phase='Completed' AND coalesce(w.result_code,'')=''`,
				operation, work.NextBuildStep(work.BuildStepStart)).Scan(&completed))
			if completed != 1 {
				t.Fatalf("successful receipts on the new RunBuild step = %d, want 1", completed)
			}
			r.builderImageEvidence(t, app, parseID(t, operation))
			return
		case "Failed", "Held", "Cancelled", "PartiallyApplied":
			t.Fatalf("recovered build operation %s ended %s (%s)", operation, phase, reason)
		}
		select {
		case <-wait.Done():
			t.Fatalf("recovered build operation %s remained %s (%s)", operation, phase, reason)
		case <-time.After(time.Second):
		}
	}
}

func (r *r6Installation) assertD035BuildEffects(t *testing.T, app work.ID, operation string, want int) {
	t.Helper()
	var evidence, artifacts, revisions, releases int
	require(t, r.admin.QueryRow(r.ctx, `SELECT
    (SELECT count(*) FROM codename.verified_builder_evidence WHERE operation_id=$1),
    (SELECT count(*) FROM codename.artifact_submissions WHERE application_id=$2),
    (SELECT count(*) FROM codename.revisions WHERE application_id=$2),
    (SELECT count(*) FROM codename.releases WHERE application_id=$2)`, operation, app).Scan(&evidence, &artifacts, &revisions, &releases))
	log := r.docker("logs", r.lab.name+"-registry-tls")
	manifests := strings.Count(string(log), "fixture registry manifest committed")
	if evidence != want || artifacts != want || revisions != want || releases != want || manifests != want {
		t.Fatalf("build effects: evidence=%d artifacts=%d revisions=%d releases=%d manifests=%d, want %d each",
			evidence, artifacts, revisions, releases, manifests, want)
	}
}
