//go:build integration

package docker_test

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const (
	r4FirstRevision = "00000000-0000-4000-8000-0000000000e8"
	r4DrainSeconds  = 5
)

// The product roles and a real Docker agent run a first deployment, a second deployment
// rollback and restart through Prepare, Verify, Shift and Drain.
func TestR4ProductDockerLifecycle(t *testing.T) {
	f, edge, engine, first, second := startR4DockerRollout(t, false)

	api, intake, key := f.startR4REST(first, second)
	const minReadySeconds = 6
	app := api.declareApplication("r4-docker-lifecycle", minReadySeconds)
	appID := work.ID(app.Metadata.Uid).String()
	appPath := r4RESTEnv + "/applications/" + appID
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	f.seedR4EdgeRoute(appID, r4AliasRoute, r4AliasHost)
	var placement string
	f.query("SELECT id::text FROM placements WHERE application_id=$1", &placement, appID)
	var slots int
	f.query("SELECT count(*) FROM assignments WHERE application_id=$1", &slots, appID)
	if slots != 0 {
		t.Fatalf("an undeployed application has %d reserved slots", slots)
	}
	firstOp, firstRev := api.deploy(app, intake, key, first)
	firstDeploy := work.ID(firstOp.Metadata.Uid).String()
	f.waitR4Rollout(firstDeploy)
	f.assertR4ReadinessWindow(appID, firstDeploy, minReadySeconds)
	f.assertR4Serving(engine, appID, placement, firstDeploy, firstRev.String(), first)
	f.assertR4Shifts(edge, firstDeploy, 2)
	edgeSession := f.assertR4RouteObservation(edge, firstDeploy, r4EdgeRoute, 2)
	f.assertR4RouteTransitionBinding(edge, firstDeploy, firstRev.String(), placement)
	if retired := f.r4Retirements(firstDeploy); len(retired) != 0 {
		t.Fatalf("a first deployment has nothing to retire: %v", retired)
	}

	f.assertR4IsolatedWorkerCannotShift(firstDeploy)

	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	secondOp, secondRev := api.deploy(app, intake, key, second)
	secondDeploy := work.ID(secondOp.Metadata.Uid).String()
	f.waitR4Rollout(secondDeploy)
	f.assertR4Serving(engine, appID, placement, secondDeploy, secondRev.String(), second)
	f.assertR4Shifts(edge, secondDeploy, 3)
	f.assertR4Retired(secondDeploy, firstRev.String())

	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	rollback := api.apply(api.plan(appPath+"/releases/rollback/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": placement, "revisionRef": firstRev.String(),
	}))
	rollbackID := work.ID(rollback.Metadata.Uid).String()
	f.waitR4Rollout(rollbackID)
	f.assertR4Serving(engine, appID, placement, rollbackID, firstRev.String(), first)
	f.assertR4Shifts(edge, rollbackID, 4)
	if current := f.assertR4RouteObservation(edge, rollbackID, r4AliasRoute, 4); current != edgeSession {
		t.Fatal("the dedicated edge session reconnected between signed observations")
	}
	f.assertR4Retired(rollbackID, secondRev.String())

	f.assertR4RESTRestart(api, edge, engine, appPath, placement, rollbackID, firstRev, first)
	f.query("SELECT count(*) FROM assignments WHERE application_id=$1 AND retired_at IS NULL", &slots, appID)
	if slots != 1 {
		t.Fatalf("the four lifecycle operations left %d active slots", slots)
	}

	stage := filepath.Join(f.root, "r4-edge", "stage")
	check(t, os.Rename(stage, stage+"-unavailable"))
	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	held := api.apply(api.plan(appPath+"/releases/rollback/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": placement, "revisionRef": secondRev.String(),
	}))
	f.assertR4UnknownShift(edge, work.ID(held.Metadata.Uid).String(), placement, firstRev.String())
}

func startR4DockerRollout(t *testing.T, configuredEdge bool) (*r2Fixture, r4Edge, *client.Client, work.Digest, work.Digest) {
	t.Helper()
	return startR4DockerFixture(t, configuredEdge, false)
}

func startR4DockerFixture(t *testing.T, configuredEdge, directRoute bool) (*r2Fixture, r4Edge, *client.Client, work.Digest, work.Digest) {
	t.Helper()
	f, edge, engine, first, second, _ := startR4DockerImages(t, configuredEdge, directRoute)
	return f, edge, engine, first, second
}

// startR4DockerImages also loads an image for each extra container config.
func startR4DockerImages(t *testing.T, configuredEdge, directRoute bool, extra ...*container.Config) (*r2Fixture, r4Edge,
	*client.Client, work.Digest, work.Digest, []work.Digest) {
	t.Helper()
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
	// The fixture tag moves again, so the second keeps a name of its own.
	must(nodes[0].engine.ImageTag(ctx, client.ImageTagOptions{Source: fixtureRepo + "@sha256:" + second.String(), Target: fixtureRepo + ":second"}))
	images := make([]work.Digest, 0, len(extra))
	for _, config := range extra {
		images = append(images, loadFixtureArchive(t, ctx, nodes[:], saveFixture(t, ctx, nodes[0].engine, labs[0].ImageID, config)))
	}
	f := r2Setup(t, ctx, root, first)
	f.directRoutes = directRoute
	f.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	f.removeSeedR4Slot()
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	edge := f.startR4Edge(labs[0], configuredEdge)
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

	return f, edge, engine, first, second, images
}

func TestR4ProductDockerDisconnectedTunnelShift(t *testing.T) {
	f, edge, engine, first, second := startR4DockerRollout(t, true)
	api, intake, key := f.startR4REST(first, second)
	app := api.declareApplication("r4-docker-tunnel", 0)
	appID := work.ID(app.Metadata.Uid).String()
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	firstOp, firstRev := api.deploy(app, intake, key, first)
	firstOperation := work.ID(firstOp.Metadata.Uid).String()
	f.waitR4Rollout(firstOperation)
	session := f.assertR4RouteObservation(edge, firstOperation, r4EdgeRoute, 2)

	f.seedR4EdgeRoute(appID, r4TunnelRoute, r4TunnelHost)
	f.seedR4Tunnel(r4TunnelRoute)
	// The provider observation may still report Connected when public DNS or
	// connector transport has become unavailable.
	f.connectR4Tunnel(r4TunnelRoute)
	api.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	secondOp, _ := api.deploy(app, intake, key, second)
	secondOperation := work.ID(secondOp.Metadata.Uid).String()
	f.assertR4DisconnectedTunnel(edge, secondOperation, appID, firstRev)
	if next := f.assertR4RouteObservation(edge, secondOperation, r4EdgeRoute, 3); next != session {
		t.Fatal("the edge reconnected between signed observations")
	}
	var runningOld bool
	for _, item := range r4WorkloadContainers(t, engine) {
		runningOld = runningOld || item.State == container.StateRunning &&
			item.Labels["codename.example/revision"] == firstRev.String()
	}
	if !runningOld || len(f.r4Retirements(secondOperation)) != 0 {
		t.Fatal("the disconnected tunnel let the previous workload retire")
	}
}

func (f *r2Fixture) assertR4ReadinessWindow(app, operation string, seconds int) {
	f.t.Helper()
	var coversWindow bool
	f.query(`WITH verified AS (
    SELECT (result->>'ObservedAt')::timestamptz AS settled_at
    FROM (SELECT payload FROM domain_events WHERE event_type='example.codename.release.checkpoint' AND source='application/' || $1
          ORDER BY occurred_at DESC, id DESC LIMIT 1) latest,
         jsonb_array_elements(latest.payload #> '{Run,Results}') AS result
    WHERE latest.payload #>> '{Run,Plan,OperationID}'=$2 AND result #>> '{Token,Phase}'='2'
)
SELECT coalesce(max(observed_at)-min(observed_at) >= make_interval(secs=>$3),false)
FROM rollout_workload_evidence, verified WHERE operation_id=$2::uuid AND observed_at<=settled_at`, &coversWindow, app, operation, float64(seconds))
	if !coversWindow {
		f.t.Fatalf("Verify completed without %d seconds of candidate readiness evidence", seconds)
	}
}

func (f *r2Fixture) assertR4RESTRestart(api r4REST, edge r4Edge, engine *client.Client, appPath, placement, release string, revision work.ID, image work.Digest) {
	f.t.Helper()
	var adminCapability bool
	f.query("SELECT coalesce(capabilities->'rollout.restart'='true',false) FROM targets WHERE id=$1", &adminCapability, r2Target)
	if adminCapability {
		f.t.Fatal("the Docker agent must supply restart capability through its authenticated session")
	}
	var app server.Application
	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	restart := api.apply(api.plan(appPath+"/restart/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": placement,
	}))
	operation := work.ID(restart.Metadata.Uid).String()
	f.waitR4Rollout(operation)
	f.assertR4Shifts(edge, operation, 5)
	running := r4WorkloadContainers(f.t, engine)
	if len(running) != 1 || running[0].Labels["codename.example/instance"] != "1" ||
		running[0].Labels["codename.example/revision"] != revision.String() ||
		!strings.Contains(running[0].Image, image.String()) || running[0].State != container.StateRunning {
		f.t.Fatalf("the node must run only the restarted instance of %s: %+v", revision, running)
	}
	f.assertR4Retired(operation, revision.String())
	var ordinal uint64
	f.query("SELECT applied_restart_ordinal FROM release_target_states WHERE release_id=$1", &ordinal, release)
	if ordinal != 1 {
		f.t.Fatalf("applied restart ordinal: %d", ordinal)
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
	if err != nil || !source.HasShift || source.Routes != 2 {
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
	f.waitR4Phase(operation, "Succeeded", 90*time.Second)
}

// waitR4Phase waits for the rollout to end in the wanted phase and logs its
// records when it does not.
func (f *r2Fixture) waitR4Phase(operation, want string, within time.Duration) {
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
	f.waitWithin(within, "rollout "+operation+" ended as "+want, func() bool {
		var phase string
		f.query("SELECT phase::text FROM operations WHERE id=$1", &phase, operation)
		if phase != want && slices.Contains([]string{"Succeeded", "Failed", "Held", "PartiallyApplied"}, phase) {
			f.t.Fatalf("rollout %s ended as %s", operation, phase)
		}
		return phase == want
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
func (f *r2Fixture) assertR4Serving(engine *client.Client, app, placement, operation, revision string, image work.Digest) {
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
WHERE latest.payload #>> '{Run,Plan,OperationID}' = $2), '')`, &stages, app, operation)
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
