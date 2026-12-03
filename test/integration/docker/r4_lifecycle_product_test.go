//go:build integration

package docker_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const (
	r4FirstRevision  = "00000000-0000-4000-8000-0000000000e8"
	r4SecondRevision = "00000000-0000-4000-8000-0000000000c8"
	r4SecondDeploy   = "00000000-0000-4000-8000-0000000000c1"
	r4Rollback       = "00000000-0000-4000-8000-0000000000d1"
	r4DrainSeconds   = 5
)

// The product roles and a real Docker agent run a first deployment, a second deployment
// rollback and restart through Prepare, Verify, Shift and Drain.
func TestR4ProductDockerLifecycle(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "r4life"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	health := func(interval time.Duration) *container.HealthConfig {
		return &container.HealthConfig{
			Test:     []string{"CMD", "/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"},
			Interval: interval, Timeout: time.Second, Retries: 3,
		}
	}
	first := loadFixture(t, ctx, nodes, labs[0].ImageID, health(time.Second))
	// The fixture tag moves to the second image, so the first keeps a name of its own.
	must(nodes[0].engine.ImageTag(ctx, client.ImageTagOptions{Source: fixtureRepo + "@sha256:" + first.String(), Target: fixtureRepo + ":first"}))
	second := loadFixture(t, ctx, nodes, labs[0].ImageID, health(2*time.Second))
	for _, image := range []work.Digest{first, second} {
		must(nodes[0].engine.ImageInspect(ctx, fixtureRepo+"@sha256:"+image.String()))
	}
	if first == second {
		t.Fatal("the two revisions need distinct image digests")
	}
	f := r2Setup(t, ctx, root, first)
	f.seedR4ProductRelease()
	f.removeSeedR4Slot()
	f.sql(`UPDATE change_plans p SET sanitized_diff='[{"Intent":{"Placements":["00000000-0000-4000-8000-0000000000e4"]}}]'::jsonb
FROM operations o WHERE (p.org_id,p.id)=(o.org_id,o.plan_id) AND o.id=$1`, r2Operation)
	f.sql(`INSERT INTO approved_docker_placement_members (org_id,operation_id,placement_id,group_generation,target_id,target_generation,agent_id,enrollment_generation)
SELECT rp.org_id,rp.release_id,rp.placement_id,g.generation,t.id,t.generation,a.id,a.enrollment_generation
FROM release_placements rp JOIN placements p ON (p.org_id,p.id)=(rp.org_id,rp.placement_id)
JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
JOIN targets t ON t.org_id=rp.org_id
JOIN agents a ON (a.org_id,a.target_id)=(t.org_id,t.id)
WHERE rp.release_id=$1 AND t.id=$2`, r2Operation, r2Target)
	f.sql(`WITH configured AS (
    SELECT org_id, id, jsonb_set(spec, '{placements,0,rollout}', jsonb_build_object('minReadySeconds', 6, 'drainTimeout', $2::integer)) AS spec
    FROM applications WHERE id=$1
)
UPDATE applications AS a SET spec = configured.spec, spec_digest = sha256(convert_to(configured.spec::text, 'UTF8'))
FROM configured WHERE (a.org_id,a.id)=(configured.org_id,configured.id)`, r2App, r4DrainSeconds)
	f.sql(`UPDATE revisions AS r SET immutable_spec = a.spec, spec_digest = a.spec_digest
FROM applications AS a WHERE (r.org_id,r.application_id)=(a.org_id,a.id) AND a.id=$1`, r2App)
	edge := f.startR4Edge(labs[0])
	f.approveR4Shift(r2Operation)
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	f.startR2Agent(r2Config{
		"role": "workload", "runtime": "docker", "installationId": r2Installation, "targetId": r2Target, "agentId": r2Agent,
		"dockerSocket": strings.TrimPrefix(nodes[0].engine.DaemonHost(), "unix://"),
		"dockerUplink": r2Config{"address": edge.workload, "peers": []string{edge.peer}, "image": fixtureRepo + "@sha256:" + first.String()},
	}, false)
	engine := nodes[0].engine
	f.wait("the rollout target has a Docker workload lease", func() bool {
		var leased bool
		f.query(`SELECT coalesce((SELECT docker_workload_lease_until>statement_timestamp()
FROM agent_progress_checkpoints WHERE agent_id=$1),false)`, &leased, r2Agent)
		return leased
	})

	started := time.Now()
	f.publishStep(2)
	f.waitR4Rollout(r2Operation)
	if held := time.Since(started); held < 6*time.Second {
		t.Fatalf("verification settled before the approved readiness window: %s", held)
	}
	f.assertR4Serving(engine, r2Operation, r4FirstRevision, first)
	f.assertR4Shift(edge, r2Operation, 2)
	if retired := f.r4Retirements(r2Operation); len(retired) != 0 {
		t.Fatalf("a first deployment has nothing to retire: %v", retired)
	}

	f.seedR4Deployment(r4SecondDeploy, r4SecondRevision, second)
	f.approveR4Shift(r4SecondDeploy)
	f.assertR4IsolatedWorkerCannotShift(r4SecondDeploy)
	f.publishOperationStep(r4SecondDeploy, "00000000-0000-4000-8000-0000000000c3", 0)
	f.waitR4Rollout(r4SecondDeploy)
	f.assertR4Serving(engine, r4SecondDeploy, r4SecondRevision, second)
	f.assertR4Shift(edge, r4SecondDeploy, 3)
	f.assertR4Retired(r4SecondDeploy, r4FirstRevision)

	f.seedR4Rollback(r4Rollback, r4FirstRevision)
	f.approveR4Shift(r4Rollback)
	f.publishOperationStep(r4Rollback, "00000000-0000-4000-8000-0000000000d3", 1)
	f.waitR4Rollout(r4Rollback)
	f.assertR4Serving(engine, r4Rollback, r4FirstRevision, first)
	f.assertR4Shift(edge, r4Rollback, 4)
	f.assertR4Retired(r4Rollback, r4SecondRevision)

	f.publishR4Restart(r4Rollback, false)
	f.waitR4Rollout(r4RestartOperation)
	f.assertR4Shift(edge, r4RestartOperation, 5)
	running := r4WorkloadContainers(t, engine)
	if len(running) != 1 || running[0].Labels["codename.example/instance"] != "1" ||
		running[0].Labels["codename.example/revision"] != r4FirstRevision ||
		!strings.Contains(running[0].Image, first.String()) || running[0].State != container.StateRunning {
		t.Fatalf("the node must run only the restarted instance of %s: %+v", r4FirstRevision, running)
	}
	f.assertR4Retired(r4RestartOperation, r4FirstRevision)
	var ordinal uint64
	f.query("SELECT applied_restart_ordinal FROM release_target_states WHERE release_id=$1", &ordinal, r4Rollback)
	if ordinal != 1 {
		t.Fatalf("applied restart ordinal: %d", ordinal)
	}
}

func (f *r2Fixture) assertR4IsolatedWorkerCannotShift(operation string) {
	f.t.Helper()
	store := must(postgres.OpenWorker(f.ctx, f.dsns["worker"], r2ID(r2Installation), 1, time.Minute))
	defer store.Close()
	setIsolation := func(degraded bool) {
		f.sql(`UPDATE servers SET isolation_degraded=$2
WHERE (org_id,id)=(SELECT org_id,server_id FROM targets WHERE id=$1)`, r2Target, degraded)
	}
	key := ports.StepKey{OrganizationID: r2ID(r2Org), OperationID: ports.OperationID(r2ID(operation)),
		Step: work.StepNumber(postgres.StageShift), TrustGeneration: 1}
	source, err := store.DockerStepSource(f.ctx, key)
	if err != nil || !source.HasShift || source.Routes != 1 {
		f.t.Fatalf("the prepared shift was not eligible before isolation: %+v %v", source, err)
	}
	setIsolation(true)
	defer setIsolation(false)
	if _, err := store.DockerStepSource(f.ctx, key); !errors.Is(err, errcode.WORK001) {
		f.t.Fatalf("isolated workload server was eligible for the edge shift: %v", err)
	}
}

func (f *r2Fixture) waitR4Rollout(operation string) {
	f.t.Helper()
	defer func() {
		if !f.t.Failed() {
			return
		}
		var state, jobs string
		f.query(`SELECT coalesce((SELECT jsonb_build_object('status', payload #> '{Run,Status}', 'current', payload #> '{Run,Current,Token}',
    'results', payload #> '{Run,Results}')::text FROM domain_events WHERE event_type='example.codename.release.checkpoint'
    ORDER BY occurred_at DESC, id DESC LIMIT 1), '')`, &state)
		f.query(`SELECT coalesce(jsonb_agg(jsonb_build_object('step', args->>'step_no', 'state', state, 'errors', errors))::text, '')
FROM codename_queue.river_job WHERE kind='operation.step' AND args->>'operation_id'=$1`, &jobs, operation)
		var receipts string
		f.query(`SELECT coalesce(jsonb_agg(jsonb_build_object('step', step_no, 'phase', phase, 'code', result_code) ORDER BY committed_at)::text, '')
FROM work_receipts WHERE operation_id=$1`, &receipts, operation)
		var steps, intents, fences, evidence string
		f.query(`SELECT coalesce(jsonb_agg(to_jsonb(s) - 'work_digest' ORDER BY step_no)::text, '') FROM operation_steps s WHERE operation_id=$1`, &steps, operation)
		f.query(`SELECT coalesce(jsonb_agg(jsonb_build_object('step', i.step_no, 'action', i.authorized_action, 'fence', i.resource_fence,
    'generation', i.resource_generation, 'signed', e.key_id IS NOT NULL) ORDER BY i.step_no)::text, '')
FROM step_signing_intents i LEFT JOIN signed_envelopes e USING (org_id, operation_id, step_no, sequence_no) WHERE i.operation_id=$1`, &intents, operation)
		f.query(`SELECT coalesce(jsonb_agg(to_jsonb(x) - 'work_digest')::text, '') FROM resource_fences x`, &fences)
		f.query(`SELECT count(*)::text || ' newest ' || coalesce((now() - max(observed_at))::text, '') FROM rollout_workload_evidence WHERE operation_id=$1`, &evidence, operation)
		f.t.Logf("rollout state=%s jobs=%s receipts=%s", state, jobs, receipts)
		f.t.Logf("steps=%s intents=%s fences=%s evidence=%s", steps, intents, fences, evidence)
	}()
	f.waitWithin(90*time.Second, "rollout "+operation+" succeeded", func() bool {
		var phase string
		f.query("SELECT phase::text FROM operations WHERE id=$1", &phase, operation)
		if phase == "Failed" || phase == "Held" || phase == "PartiallyApplied" {
			f.t.Fatalf("rollout %s ended as %s", operation, phase)
		}
		return phase == "Succeeded"
	})
}

func r4WorkloadContainers(t *testing.T, engine *client.Client) []container.Summary {
	t.Helper()
	all := must(engine.ContainerList(t.Context(), client.ContainerListOptions{All: true}))
	var workloads []container.Summary
	for _, item := range all.Items {
		if item.Labels["codename.example/uplink-resource"] == "" {
			workloads = append(workloads, item)
		}
	}
	return workloads
}

// assertR4Serving checks the node runs exactly the released instance and the rollout recorded every stage.
func (f *r2Fixture) assertR4Serving(engine *client.Client, operation, revision string, image work.Digest) {
	f.t.Helper()
	running := r4WorkloadContainers(f.t, engine)
	if len(running) != 1 || running[0].Labels["codename.example/revision"] != revision ||
		!strings.Contains(running[0].Image, image.String()) || running[0].State != container.StateRunning {
		f.t.Fatalf("the node must run only revision %s: %+v", revision, running)
	}
	var stages, active, healthy string
	f.query(`SELECT coalesce((SELECT string_agg(result->'Token'->>'Phase' || ':' || (result->>'Effect'), ',' ORDER BY position)
FROM (SELECT payload FROM domain_events WHERE event_type='example.codename.release.checkpoint' AND source='application/' || $1
      ORDER BY occurred_at DESC, id DESC LIMIT 1) AS latest,
     jsonb_array_elements(latest.payload #> '{Run,Results}') WITH ORDINALITY AS items(result, position)
WHERE latest.payload #>> '{Run,Plan,OperationID}' = $2), '')`, &stages, r2App, operation)
	const placement = "00000000-0000-4000-8000-0000000000e4"
	f.query("SELECT active_revision_id::text FROM release_placement_states WHERE placement_id=$1", &active, placement)
	f.query("SELECT last_healthy_revision_id::text FROM release_placement_states WHERE placement_id=$1", &healthy, placement)
	if stages != "1:1,2:1,3:1,4:1" || active != revision || healthy != revision {
		f.t.Fatalf("rollout %s: stages=%s active=%s healthy=%s", operation, stages, active, healthy)
	}
}

type r4Retirement struct {
	Revision string
	Drain    uint32
	Ordinal  uint64
}

// r4Retirements reads what the node signed as completed retirements for the operation.
func (f *r2Fixture) r4Retirements(operation string) []r4Retirement {
	f.t.Helper()
	rows, err := f.admin.Query(f.ctx, `SELECT intent.canonical_input, receipt.report_signing_bytes, receipt.report_signature
FROM codename.step_signing_intents intent JOIN codename.work_receipts receipt USING (org_id, operation_id, step_no, sequence_no)
WHERE intent.operation_id=$1 AND intent.authorized_action='RetireRevision' AND receipt.phase='Completed' AND receipt.result_code IS NULL
ORDER BY intent.step_no`, operation)
	check(f.t, err)
	defer rows.Close()
	var retired []r4Retirement
	for rows.Next() {
		var input, signed, signature []byte
		check(f.t, rows.Scan(&input, &signed, &signature))
		receipt := must(agentwire.DecodeCommittedReceipt(signed, signature))
		retire := must(agentwire.DecodeEnvelopeInput(input)).GetRetireRevision()
		if receipt.ReceiptPhase != agentwire.Completed || receipt.Step%4 != 3 || retire == nil {
			f.t.Fatalf("retirement receipt: phase=%v step=%d input=%v", receipt.ReceiptPhase, receipt.Step, retire)
		}
		retired = append(retired, r4Retirement{Revision: retire.RevisionId, Drain: retire.DrainTimeoutSeconds, Ordinal: retire.RestartOrdinal})
	}
	check(f.t, rows.Err())
	return retired
}

func (f *r2Fixture) assertR4Retired(operation, revision string) {
	f.t.Helper()
	retired := f.r4Retirements(operation)
	if len(retired) != 1 || retired[0] != (r4Retirement{Revision: revision, Drain: r4DrainSeconds}) {
		f.t.Fatalf("rollout %s must retire revision %s within the approved drain limit: %v", operation, revision, retired)
	}
}

func (f *r2Fixture) seedR4Deployment(operation, revision string, image work.Digest) {
	f.t.Helper()
	const artifact = "00000000-0000-4000-8000-0000000000c7"
	f.seedR4Operation(operation, "planAppDeploy", `{"baseGeneration":1,"placementRefs":["00000000-0000-4000-8000-0000000000e4"],
"oci":{"digest":"sha256:`+image.String()+`","registryRef":"00000000-0000-4000-8000-0000000000e1"}}`)
	f.sql(`INSERT INTO artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
SELECT org_id,project_id,environment_id,application_id,$1,registry_id,decode($2,'hex'),platforms
FROM artifact_submissions WHERE application_id=$3`, artifact, image.String(), r2App)
	f.sql(`INSERT INTO revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id)
SELECT r.org_id,r.project_id,r.environment_id,r.application_id,$1::uuid,sha256($1::uuid::text::bytea),r.immutable_spec,o.id,o.plan_id
FROM revisions r JOIN operations o ON o.org_id=r.org_id WHERE r.id=$2 AND o.id=$3`, revision, r4FirstRevision, operation)
	f.sql(`INSERT INTO revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
SELECT org_id,project_id,environment_id,application_id,id,$2 FROM revisions WHERE id=$1`, revision, artifact)
	f.seedR4Release(operation, revision)
}

func (f *r2Fixture) seedR4Rollback(operation, revision string) {
	f.t.Helper()
	f.seedR4Operation(operation, "planReleaseRollback",
		`{"baseGeneration":1,"placementRef":"00000000-0000-4000-8000-0000000000e4","revisionRef":"`+revision+`"}`)
	f.seedR4Release(operation, revision)
}

// seedR4Operation stands in for the API approval of another plan on the same application.
func (f *r2Fixture) seedR4Operation(operation, action, input string) {
	f.t.Helper()
	plan := operation[:len(operation)-1] + "0"
	f.sql(`INSERT INTO change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,$1::uuid,p.project_id,p.environment_id,p.actor_id,p.actor_kind,$2,p.subject_kind,p.subject_id,
p.input_digest,p.diff_digest,sha256($1::uuid::text::bytea),$3::jsonb,p.sanitized_diff,
p.base_generation,p.base_policy_generation,p.trust_generation,p.risk_level,p.impact,p.change_count,'Applied',p.expires_at
FROM operations o JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id) WHERE o.id=$4`, plan, action, input, r2Operation)
	f.sql(`INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.id,p.plan_digest,p.actor_id,p.subject_kind,p.subject_id,p.action,
'environment',o.authority,o.authority_ref,o.trust_generation,o.policy_generation
FROM change_plans p JOIN operations o ON o.org_id=p.org_id WHERE p.id=$2 AND o.id=$3`, operation, plan, r2Operation)
	f.sql("INSERT INTO operation_index(id,org_id) VALUES ($1,$2)", operation, r2Org)
	f.sql(`INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT a.org_id,o.id,a.policy_generation,a.subject_id,a.authorized_by,o.plan_digest,a.authority,a.principal_user_id,a.principal_session_id
FROM operations o JOIN operation_authorizations a ON a.org_id=o.org_id WHERE o.id=$1 AND a.operation_id=$2`, operation, r2Operation)
}

// seedR4Release mirrors the API acceptance: the application generation advances and the release carries it.
func (f *r2Fixture) seedR4Release(operation, revision string) {
	f.t.Helper()
	f.sql("UPDATE applications SET generation = generation + 1 WHERE id=$1", r2App)
	f.sql(`INSERT INTO releases(org_id, project_id, environment_id, application_id, id, revision_id, generation, phase)
SELECT r.org_id, r.project_id, r.environment_id, r.application_id, $1, r.id, app.generation, 'Pending'
FROM revisions r JOIN applications app ON (app.org_id, app.id) = (r.org_id, r.application_id) WHERE r.id=$2`, operation, revision)
	f.sql(`INSERT INTO release_placements(org_id, project_id, environment_id, application_id, release_id, placement_id)
SELECT org_id, project_id, environment_id, application_id, $1, id FROM placements WHERE application_id=$2`, operation, r2App)
	f.sql("UPDATE operations SET release_id=$1 WHERE id=$1", operation)
}
