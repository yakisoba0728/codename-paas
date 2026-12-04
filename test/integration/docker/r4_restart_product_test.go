//go:build integration

package docker_test

import (
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const (
	r4RestartOperation = "00000000-0000-4000-8000-0000000000b1"
	r4Placement        = "00000000-0000-4000-8000-0000000000e4"
	r4OtherPlacement   = "00000000-0000-4000-8000-0000000000e9"
)

func TestR4ProductBindsRestartOrdinalToNodeReceipt(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r4-restart-", UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID, &container.HealthConfig{
		Test:     []string{"CMD", "/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"},
		Interval: time.Second, Timeout: time.Second, Retries: 3,
	})
	f := r2Setup(t, ctx, root, digest)
	f.seedR4ProductRelease()
	f.sql("UPDATE services SET availability='replicated' WHERE application_id=$1", r2App)
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	t.Cleanup(f.logR4RestartProgress)
	f.startAgent(strings.TrimPrefix(nodes[0].engine.DaemonHost(), "unix://"))
	f.publish()
	f.wait("initial release has a real node receipt", func() bool {
		return f.countWorkReceipt(r2Operation) == 1
	})
	f.waitR4Rollout(r2Operation)
	f.seedR4LaterReceipts(digest)
	f.sql(`UPDATE applications SET spec=jsonb_set(spec,'{placements,0,rollout}', '{"minReadySeconds":600}'::jsonb)
WHERE id=$1`, r2App)
	f.publishR4Restart(r2Operation, true)

	f.wait("restart has a real Prepare receipt", func() bool {
		return f.countWorkReceipt(r4RestartOperation) == 1
	})
	f.wait("candidate observation from the Docker agent", func() bool {
		var observed bool
		f.query(`SELECT EXISTS (
    SELECT FROM rollout_workload_evidence e
    JOIN operation_steps s USING (org_id, operation_id, step_no, target_id, agent_id, work_digest)
    WHERE e.operation_id=$1 AND e.step_no=0 AND e.target_id=$2 AND e.agent_id=$3 AND e.restart_ordinal=1
)`, &observed, r4RestartOperation, r2Target, r2Agent)
		return observed
	})
	var ordinal uint64
	f.query("SELECT applied_restart_ordinal FROM release_target_states WHERE release_id=$1", &ordinal, r2Operation)
	if ordinal != 0 {
		t.Fatalf("Prepare marked restart ordinal %d active before Shift", ordinal)
	}
	effects := must(nodes[0].engine.ContainerList(ctx, client.ContainerListOptions{}))
	if len(effects.Items) != 2 {
		t.Fatalf("restart must prepare a replacement while retaining the prior revision, replicas=%d", len(effects.Items))
	}
	seen := make(map[string]bool, len(effects.Items))
	for _, effect := range effects.Items {
		if !strings.Contains(effect.Image, digest.String()) {
			t.Fatalf("restart did not preserve artifact digest: %s", effect.Image)
		}
		seen[effect.Labels["codename.example/instance"]] = true
	}
	if !seen["0"] || !seen["1"] {
		t.Fatalf("active restart ordinals: %v", seen)
	}
}

func (f *r2Fixture) logR4RestartProgress() {
	if !f.t.Failed() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 2*time.Second)
	defer cancel()
	var progress string
	err := f.admin.QueryRow(ctx, `
SELECT jsonb_build_object(
    'operations', (SELECT jsonb_agg(jsonb_build_array(id, phase, reason, failure_class))
        FROM operations WHERE id IN ($1,$2)),
    'outbox', (SELECT jsonb_agg(jsonb_build_array(operation_id, event_kind, published_at IS NOT NULL))
        FROM outbox WHERE operation_id IN ($1,$2)),
    'river', (SELECT jsonb_agg(jsonb_build_array(args->>'operation_id', args->>'step_no', kind, state, attempt,
        ARRAY(SELECT coalesce(substring(item->>'error' FROM 'E-[A-Z]+-[0-9]+'),
            substring(item->>'error' FROM 'SQLSTATE [0-9A-Z]+')) FROM unnest(errors) item)))
        FROM codename_queue.river_job WHERE args->>'operation_id' IN ($1::uuid::text,$2::uuid::text)),
    'role_operations', (SELECT jsonb_agg(jsonb_build_array(usename, state, wait_event_type, wait_event,
        extract(epoch FROM clock_timestamp()-query_start)::int, pg_blocking_pids(pid)))
        FROM pg_stat_activity WHERE usename IN ('cn_r2i_worker', 'cn_r2i_signer', 'cn_r2i_gateway') AND state <> 'idle'),
    'readiness', (SELECT jsonb_agg(jsonb_build_array(operation_id, step_no, reports, newest))
        FROM (SELECT operation_id, step_no, count(*) reports, max(observed_at) newest
            FROM rollout_workload_evidence WHERE operation_id IN ($1,$2) GROUP BY operation_id, step_no) evidence),
    'steps', (SELECT jsonb_agg(jsonb_build_array(operation_id, step_no, attempt, completed_at IS NOT NULL))
        FROM operation_steps WHERE operation_id IN ($1,$2)),
    'signatures', (SELECT jsonb_agg(jsonb_build_array(operation_id, step_no, sequence_no))
        FROM signed_envelopes WHERE operation_id IN ($1,$2)),
    'receipts', (SELECT jsonb_agg(jsonb_build_array(operation_id, step_no, phase, result_code))
        FROM work_receipts WHERE operation_id IN ($1,$2)))::text`, r2Operation, r4RestartOperation).Scan(&progress)
	if err != nil {
		f.t.Logf("restart progress query: %v", err)
		return
	}
	f.t.Logf("restart progress: %s", progress)
}

func (f *r2Fixture) countWorkReceipt(operation string) int {
	f.t.Helper()
	var count int
	f.query("SELECT count(*) FROM work_receipts WHERE operation_id=$1 AND step_no=0 AND phase='Completed' AND result_code IS NULL", &count, operation)
	return count
}

// seedR4LaterReceipts records completed work that followed the serving revision on its target and
// service: the same revision for another placement, then a candidate revision that never served.
func (f *r2Fixture) seedR4LaterReceipts(image work.Digest) {
	f.t.Helper()
	const service, revision, candidate = "00000000-0000-4000-8000-0000000000e2",
		"00000000-0000-4000-8000-0000000000e8", "00000000-0000-4000-8000-0000000000ea"
	for later, ids := range [][2]string{{r4OtherPlacement, revision}, {r4Placement, candidate}} {
		_, input, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: r2ID(r2App), Service: r2ID(service), Placement: r2ID(ids[0]), Revision: r2ID(ids[1]),
			Slot: 1, Repository: fixtureRepo, ImageDigest: image, Port: 8080,
		})
		check(f.t, err)
		digest := sha256.Sum256(input)
		f.sql(`
WITH served AS (
    SELECT * FROM step_signing_intents WHERE operation_id=$1 AND step_no=0
), step AS (
    INSERT INTO operation_steps (org_id,operation_id,step_no,attempt,work_digest,target_id,agent_id,completed_at)
    SELECT org_id,operation_id,$2,attempt,$3,target_id,agent_id,now() FROM served
), intent AS (
    INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
        resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
        policy_generation,enrollment_generation,trust_generation,lease_fence)
    SELECT org_id,operation_id,$2,sequence_no,attempt,target_id,agent_id,role,resource_id,
        resource_generation,resource_fence+$2,$3,sha256($3),authorized_action,$4,issued_at,expires_at,
        policy_generation,enrollment_generation,trust_generation,lease_fence FROM served
), envelope AS (
    INSERT INTO signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature)
    SELECT org_id,operation_id,$2,sequence_no,key_id,signature FROM signed_envelopes WHERE operation_id=$1 AND step_no=0
), receipt AS (
    INSERT INTO work_receipts (org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,phase,
        observed_generation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
    SELECT org_id,operation_id,$2,$3,sequence_no,attempt,agent_id,target_id,phase,
        observed_generation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature
    FROM work_receipts WHERE operation_id=$1 AND step_no=0 AND phase='Completed'
)
UPDATE resource_fences AS fence SET fence_token=served.resource_fence+$2, work_digest=$3 FROM served
WHERE (fence.org_id,fence.target_id,fence.resource_id)=(served.org_id,served.target_id,served.resource_id)`,
			r2Operation, later+1, digest[:], input)
	}
}

func (f *r2Fixture) publishR4Restart(release string, secondPlacement bool) {
	f.t.Helper()
	const plan = "00000000-0000-4000-8000-0000000000b0"
	f.sql(`UPDATE placements SET issued_restart_ordinal=1 WHERE id=$1`, r4Placement)
	f.sql(`INSERT INTO change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.actor_id,p.actor_kind,'planAppRestart',p.subject_kind,p.subject_id,
p.input_digest,p.diff_digest,sha256('restart-plan'::bytea),'{"baseGeneration":1}',
jsonb_build_array(jsonb_build_object('Changes',jsonb_build_array(jsonb_build_object(
    'Placement',$2::text,'Target',$3::text,'Revision',r.revision_id,'Before',0,'After',1,'Interruption','')))),
p.base_generation,p.base_policy_generation,p.trust_generation,'change','rolling',1,'Applied',p.expires_at
FROM operations o JOIN releases r ON (r.org_id,r.id)=(o.org_id,o.release_id)
JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id) WHERE o.id=$4`, plan, r4Placement, r2Target, release)
	f.sql(`INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.id,p.plan_digest,p.actor_id,p.subject_kind,p.subject_id,p.action,
'environment',o.authority,o.authority_ref,o.trust_generation,o.policy_generation
FROM change_plans p JOIN operations o ON o.org_id=p.org_id WHERE p.id=$2 AND o.id=$3`, r4RestartOperation, plan, release)
	if secondPlacement {
		f.seedR4SecondPlacement(release)
	}
	f.sql(`INSERT INTO approved_restart_steps (org_id, plan_id, plan_digest, step_no, placement_id, target_id,
revision_id, previous_ordinal, issued_ordinal, interrupts)
SELECT p.org_id,p.id,p.plan_digest,approved.step_no,approved.placement_id,$2,r.revision_id,0,1,false
FROM change_plans p JOIN releases r ON r.org_id=p.org_id
CROSS JOIN (VALUES (0,$1::uuid),(1,$5::uuid)) AS approved(step_no,placement_id)
WHERE p.id=$3 AND r.id=$4 AND (approved.step_no=0 OR $6)`, r4Placement, r2Target, plan, release, r4OtherPlacement, secondPlacement)
	f.sql("INSERT INTO operation_index(id,org_id) VALUES ($1,$2)", r4RestartOperation, r2Org)
	f.sql(`INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT a.org_id,o.id,a.policy_generation,a.subject_id,a.authorized_by,o.plan_digest,a.authority,a.principal_user_id,a.principal_session_id
FROM operations o JOIN operation_authorizations a ON a.org_id=o.org_id WHERE o.id=$1 AND a.operation_id=$2`, r4RestartOperation, release)
	f.approveR4Shift(r4RestartOperation)
	f.publishOperationStep(r4RestartOperation, "00000000-0000-4000-8000-0000000000b2", 1)
}

func (f *r2Fixture) seedR4SecondPlacement(release string) {
	f.t.Helper()
	// A second placement serves the revision on this target; its restart is the next approved stage.
	f.sql(`INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas,issued_restart_ordinal)
SELECT org_id,project_id,environment_id,application_id,$2,service_id,group_id,'secondary',desired_replicas,issued_restart_ordinal
FROM placements WHERE id=$1`, r4Placement, r4OtherPlacement)
	f.sql(`INSERT INTO release_placement_states (org_id,project_id,environment_id,application_id,placement_id,active_revision_id,last_healthy_revision_id)
SELECT org_id,project_id,environment_id,application_id,$2,active_revision_id,last_healthy_revision_id
FROM release_placement_states WHERE placement_id=$1`, r4Placement, r4OtherPlacement)
}
