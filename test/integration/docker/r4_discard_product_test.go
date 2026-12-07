//go:build integration

package docker_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/api/types/container"
)

// A candidate that never opens its approved port fails its readiness window.
// The same rollout retires it on the node through the signer before it ends
// Failed, and the instance that served keeps serving.
func TestR4ProductDiscardsFailedCandidate(t *testing.T) {
	testR4ProductDiscard(t, r4DiscardPlain)
}

// The retirement of a failed candidate is a system compensation. A principal
// revoked while the run discards does not hold it, and the operation keeps the
// failed Verify as its phase until it ends Failed (D-012, E2E-09 ruling R-6 and
// 「단계 시작 재평가」).
func TestR4ProductDiscardIgnoresRevokedPrincipal(t *testing.T) {
	testR4ProductDiscard(t, r4DiscardRevoked)
}

// A policy changed while the run discards does not hold it either. The signer
// signs the retirement with the generation of the node's session, the
// candidate is retired and the operation ends Failed (failed-candidate
// follow-up ruling R-1).
func TestR4ProductDiscardSignsWithTheSessionPolicy(t *testing.T) {
	testR4ProductDiscard(t, r4DiscardPolicyChanged)
}

type r4DiscardCase int

const (
	r4DiscardPlain r4DiscardCase = iota
	r4DiscardRevoked
	r4DiscardPolicyChanged
)

func testR4ProductDiscard(t *testing.T, mode r4DiscardCase) {
	revoke := mode == r4DiscardRevoked
	t.Helper()
	// The readiness window runs out two minutes after the candidate starts.
	testkit.WithLiveTimeout(t, 8*time.Minute)
	closed := &container.Config{Cmd: []string{"/bin/httpd", "-f", "-p", "8081", "-h", "/data"}}
	f, _, engine, first, _, extra := startR4DockerImages(t, false, false, closed)
	unready := extra[0]

	api, intake, key := f.startR4REST(first, unready)
	const minReadySeconds = 2
	app := api.declareApplication("r4-docker-discard", minReadySeconds)
	appID := work.ID(app.Metadata.Uid).String()
	appPath := r4RESTEnv + "/applications/" + appID
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	var placement string
	f.query("SELECT id::text FROM placements WHERE application_id=$1", &placement, appID)

	served, servedRev := api.deploy(app, intake, key, first)
	servedDeploy := work.ID(served.Metadata.Uid).String()
	f.waitR4Rollout(servedDeploy)
	f.assertR4Serving(engine, appID, placement, servedDeploy, servedRev.String(), first)

	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	f.recordR4OperationPhases()
	failed, candidate := api.deploy(app, intake, key, unready)
	failedDeploy := work.ID(failed.Metadata.Uid).String()
	if mode != r4DiscardPlain {
		f.holdR4OnDiscard(failedDeploy, mode)
	}
	f.waitR4Phase(failedDeploy, "Failed", 4*time.Minute)
	if phases := f.r4OperationPhases(failedDeploy); slices.Contains(phases, "Drain") || slices.Contains(phases, "Held") ||
		!slices.Contains(phases, "Verify") {
		t.Fatalf("the discarding rollout must keep its failed Verify until it ends Failed: %v", phases)
	}
	if revoke {
		var revoked bool
		f.query(`SELECT s.revoked_at IS NOT NULL FROM codename.operations o JOIN codename.human_sessions s ON s.id=o.authority_ref WHERE o.id=$1`,
			&revoked, failedDeploy)
		if !revoked {
			t.Fatal("the fixture must revoke the approving principal during the discard")
		}
	}
	if mode == r4DiscardPolicyChanged {
		// The retirement carries the generation the node's session is bound
		// to, past the one the operation was accepted with.
		var generations []int64
		f.query(`SELECT ARRAY[o.policy_generation::bigint, org.policy_generation::bigint, i.policy_generation::bigint]
FROM codename.operations o JOIN codename.organizations org ON org.id = o.org_id
JOIN codename.step_signing_intents i ON (i.org_id, i.operation_id) = (o.org_id, o.id)
JOIN codename.signed_envelopes e ON (e.org_id, e.operation_id, e.step_no, e.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
WHERE o.id=$1 AND i.authorized_action='RetireRevision'`, &generations, failedDeploy)
		accepted, current, signed := generations[0], generations[1], generations[2]
		if current <= accepted || signed != current {
			t.Fatalf("the discard must be signed with the session generation %d, accepted %d, signed %d", current, accepted, signed)
		}
	}
	// The node signed the candidate's failing probe, so the failure is the
	// app's health and stays so after the discard (E2E-06 ruling R-1·R-3).
	if unready := f.r4UnreadyReports(failedDeploy); unready == 0 {
		t.Fatal("the node must have reported the candidate unready")
	}
	var class string
	f.query("SELECT coalesce(failure_class, '') FROM codename.operations WHERE id=$1", &class, failedDeploy)
	if class != "user_health" {
		t.Fatalf("the failed rollout must keep failureClass user_health through its discard, got %q", class)
	}
	retired := f.r4Retirements(failedDeploy)
	if len(retired) != 1 {
		var intents, receipts, state string
		f.query(`SELECT coalesce(jsonb_agg(jsonb_build_object('step', i.step_no, 'attempt', i.attempt, 'action', i.authorized_action,
    'signed', e.key_id IS NOT NULL) ORDER BY i.step_no)::text, '')
FROM codename.step_signing_intents i LEFT JOIN codename.signed_envelopes e USING (org_id, operation_id, step_no, sequence_no)
WHERE i.operation_id=$1`, &intents, failedDeploy)
		f.query(`SELECT coalesce(jsonb_agg(jsonb_build_object('step', step_no, 'phase', phase, 'code', result_code) ORDER BY committed_at)::text, '')
FROM codename.work_receipts WHERE operation_id=$1`, &receipts, failedDeploy)
		f.query(`SELECT coalesce((SELECT (payload->'Run')::text FROM codename.domain_events
WHERE event_type='example.codename.release.checkpoint' ORDER BY occurred_at DESC, id DESC LIMIT 1), '')`, &state)
		t.Logf("discard intents=%s receipts=%s run=%s", intents, receipts, state)
	}
	if len(retired) != 1 || retired[0] != (r4Retirement{Revision: candidate.String(), Drain: r4DrainSeconds}) {
		t.Fatalf("the failed rollout must retire only its own candidate %s: %v", candidate, retired)
	}
	running := r4WorkloadContainers(t, engine)
	if len(running) != 1 || running[0].Labels["codename.example/revision"] != servedRev.String() ||
		running[0].State != container.StateRunning {
		t.Fatalf("the node must keep only the serving revision %s: %+v", servedRev, running)
	}
	var active, healthy string
	f.query("SELECT active_revision_id::text FROM release_placement_states WHERE placement_id=$1", &active, placement)
	f.query("SELECT last_healthy_revision_id::text FROM release_placement_states WHERE placement_id=$1", &healthy, placement)
	if active != servedRev.String() || healthy != servedRev.String() {
		t.Fatalf("the discard moved the placement: active=%s healthy=%s", active, healthy)
	}
	if revoke {
		// The session that approved the rollout is revoked, so the API is not
		// asked again. waitR4Phase read the terminal phase above.
		return
	}
	var operation server.Operation
	api.call(http.MethodGet, "/api/v1/operations/"+failedDeploy, nil, "", http.StatusOK, &operation)
	if operation.Status == nil || operation.Status.Phase != "Failed" {
		t.Fatalf("the discarded rollout must end Failed: %+v", operation.Status)
	}
}

// recordR4OperationPhases keeps every phase an operation passes through, so a
// test can assert phases that last only for a moment.
func (f *r2Fixture) recordR4OperationPhases() {
	f.t.Helper()
	f.sql(`CREATE SCHEMA IF NOT EXISTS r4_fixture`)
	f.sql(`GRANT USAGE ON SCHEMA r4_fixture TO PUBLIC`)
	f.sql(`CREATE TABLE IF NOT EXISTS r4_fixture.r4_operation_phases (operation_id uuid NOT NULL, phase text NOT NULL,
    seen_at timestamptz NOT NULL DEFAULT clock_timestamp())`)
	f.sql(`CREATE OR REPLACE FUNCTION r4_fixture.r4_record_operation_phase() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO r4_fixture.r4_operation_phases (operation_id, phase) VALUES (NEW.id, NEW.phase::text);
    RETURN NEW;
END $$`)
	f.sql(`GRANT EXECUTE ON FUNCTION r4_fixture.r4_record_operation_phase() TO PUBLIC`)
	f.sql(`CREATE OR REPLACE TRIGGER r4_record_operation_phase AFTER INSERT OR UPDATE OF phase ON codename.operations
FOR EACH ROW EXECUTE FUNCTION r4_fixture.r4_record_operation_phase()`)
}

func (f *r2Fixture) r4OperationPhases(operation string) []string {
	f.t.Helper()
	var phases []string
	f.query(`SELECT coalesce(array_agg(phase ORDER BY seen_at), '{}') FROM r4_fixture.r4_operation_phases WHERE operation_id=$1`,
		&phases, operation)
	return phases
}

// holdR4OnDiscard revokes the session that approved the operation, or raises
// the organization's policy generation, in the transaction that records the
// run's discard, before its retirement step starts.
func (f *r2Fixture) holdR4OnDiscard(operation string, mode r4DiscardCase) {
	f.t.Helper()
	hold := `UPDATE codename.human_sessions s SET revoked_at = clock_timestamp()
        FROM codename.operations o WHERE o.id = TG_ARGV[0]::uuid AND s.id = o.authority_ref AND s.revoked_at IS NULL;`
	if mode == r4DiscardPolicyChanged {
		hold = `UPDATE codename.organizations org SET policy_generation = org.policy_generation + 1
        FROM codename.operations o WHERE o.id = TG_ARGV[0]::uuid AND org.id = o.org_id
          AND org.policy_generation = o.policy_generation;`
	}
	f.sql(`CREATE OR REPLACE FUNCTION r4_fixture.r4_revoke_on_discard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.event_type = 'example.codename.release.checkpoint' AND NEW.payload #>> '{Run,Discarding}' = 'true'
       AND NEW.payload #>> '{Run,Status}' = '1' THEN
        ` + hold + `
    END IF;
    RETURN NEW;
END $$`)
	f.sql(`GRANT EXECUTE ON FUNCTION r4_fixture.r4_revoke_on_discard() TO PUBLIC`)
	f.sql(`CREATE OR REPLACE TRIGGER r4_revoke_on_discard AFTER INSERT ON codename.domain_events
FOR EACH ROW EXECUTE FUNCTION r4_fixture.r4_revoke_on_discard('` + operation + `')`)
}

// r4UnreadyReports counts the stored candidate reports of the operation whose
// node-signed bytes say the candidate was not ready.
func (f *r2Fixture) r4UnreadyReports(operation string) int {
	f.t.Helper()
	rows, err := f.admin.Query(f.ctx, `SELECT report_signing_bytes, report_signature FROM codename.rollout_workload_evidence
WHERE operation_id=$1`, operation)
	check(f.t, err)
	defer rows.Close()
	unready := 0
	for rows.Next() {
		var signed, signature []byte
		check(f.t, rows.Scan(&signed, &signature))
		report := must(workcodec.DecodeCommittedObservation(signed, signature))
		if len(report.GetResources()) == 1 && !report.GetResources()[0].GetReady() {
			unready++
		}
	}
	check(f.t, rows.Err())
	return unready
}
