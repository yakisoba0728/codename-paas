//go:build integration

package docker_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const r4RestartOperation = "00000000-0000-4000-8000-0000000000b1"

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
	f.startAgent(strings.TrimPrefix(nodes[0].engine.DaemonHost(), "unix://"))
	f.publish()
	f.wait("initial release has a real node receipt", func() bool {
		return f.countWorkReceipt(r2Operation) == 1
	})
	// Set up an already-serving release for this test on the boundary of the restart.
	f.seedR4ServingCheckpoint()
	f.publishR4Restart()

	f.wait("restart has a real node receipt and recorded ordinal", func() bool {
		var ordinal uint64
		f.query("SELECT applied_restart_ordinal FROM release_target_states WHERE release_id=$1", &ordinal, r2Operation)
		return ordinal == 1 && f.countWorkReceipt(r4RestartOperation) == 1
	})
	f.wait("candidate observation from the Docker agent", func() bool {
		var facts int
		f.query("SELECT count(*) FROM rollout_workload_evidence WHERE operation_id=$1 AND restart_ordinal=1", &facts, r4RestartOperation)
		return facts == 1
	})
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

func (f *r2Fixture) countWorkReceipt(operation string) int {
	f.t.Helper()
	var count int
	f.query("SELECT count(*) FROM work_receipts WHERE operation_id=$1 AND phase='Completed' AND result_code IS NULL", &count, operation)
	return count
}

func (f *r2Fixture) seedR4ServingCheckpoint() {
	f.t.Helper()
	store := must(postgres.OpenWorker(f.ctx, f.dsns["worker"], r2ID(r2Installation), 1, time.Minute))
	defer store.Close()
	ref := model.ScopeRef{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
		ProjectID: r2ID("00000000-0000-4000-8000-0000000000a2"), EnvironmentID: r2ID("00000000-0000-4000-8000-0000000000a3")}
	subject := must(model.NewSubject(model.SubjectID(r2ID("00000000-0000-4000-8000-000000000031")), model.SubjectSystem))
	scope := must(model.NewTenantScope(subject, work.ScopeEnvironment, ref))
	check(f.t, store.UpdateRollout(f.ctx, scope, r2ID(r2App), func(state *releases.State) error {
		for _, phase := range []releases.Phase{releases.Verify, releases.Shift, releases.Drain} {
			cmd, active, err := state.Next(r2ID(r2Operation))
			if err != nil || !active || cmd.Token.Phase != phase {
				return fmt.Errorf("serving fixture phase: got=%d want=%d active=%t err=%v", cmd.Token.Phase, phase, active, err)
			}
			if err := state.Record(releases.Result{Token: cmd.Token, Effect: releases.Succeeded, ObservedAt: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	}))
}

func (f *r2Fixture) publishR4Restart() {
	f.t.Helper()
	const plan = "00000000-0000-4000-8000-0000000000b0"
	const placement = "00000000-0000-4000-8000-0000000000e4"
	f.sql(`UPDATE placements SET issued_restart_ordinal=1 WHERE id=$1`, placement)
	f.sql(`INSERT INTO change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.actor_id,p.actor_kind,'planAppRestart',p.subject_kind,p.subject_id,
p.input_digest,p.diff_digest,sha256('restart-plan'::bytea),'{"baseGeneration":1}',
jsonb_build_array(jsonb_build_object('Changes',jsonb_build_array(jsonb_build_object(
    'Placement',$2::text,'Target',$3::text,'Revision',r.revision_id,'Before',0,'After',1,'Interruption','')))),
p.base_generation,p.base_policy_generation,p.trust_generation,'change','rolling',1,'Applied',p.expires_at
FROM operations o JOIN releases r ON (r.org_id,r.id)=(o.org_id,o.release_id)
JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id) WHERE o.id=$4`, plan, placement, r2Target, r2Operation)
	f.sql(`INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.id,p.plan_digest,p.actor_id,p.subject_kind,p.subject_id,p.action,
'environment',o.authority,o.authority_ref,o.trust_generation,o.policy_generation
FROM change_plans p JOIN operations o ON o.org_id=p.org_id WHERE p.id=$2 AND o.id=$3`, r4RestartOperation, plan, r2Operation)
	f.sql(`INSERT INTO approved_restart_steps (org_id, plan_id, plan_digest, step_no, placement_id, target_id,
revision_id, previous_ordinal, issued_ordinal, interrupts)
SELECT p.org_id,p.id,p.plan_digest,0,$1,$2,r.revision_id,0,1,false
FROM change_plans p JOIN releases r ON r.org_id=p.org_id WHERE p.id=$3 AND r.id=$4`, placement, r2Target, plan, r2Operation)
	f.sql("INSERT INTO operation_index(id,org_id) VALUES ($1,$2)", r4RestartOperation, r2Org)
	f.sql(`INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT a.org_id,o.id,a.policy_generation,a.subject_id,a.authorized_by,o.plan_digest,a.authority,a.principal_user_id,a.principal_session_id
FROM operations o JOIN operation_authorizations a ON a.org_id=o.org_id WHERE o.id=$1 AND a.operation_id=$2`, r4RestartOperation, r2Operation)
	f.publishOperationStep(r4RestartOperation, "00000000-0000-4000-8000-0000000000b2", 0)
}
