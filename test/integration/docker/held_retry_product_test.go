//go:build integration

package docker_test

import (
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestProductDockerHeldRouteRetryPreservesEffect(t *testing.T) {
	f, edge, incident, _ := startUnknownEdgeResult(t, false)
	prod := f.heldProductREST()
	path := "/api/v1/operations/" + incident + "/resolve-held/plan"
	for _, resolution := range []string{"skip", "rollback"} {
		var denied server.Problem
		prod.call(http.MethodPost, path, r2Config{"baseGeneration": 1, "resolution": resolution, "reason": "reviewed edge incident"}, "", 422, &denied)
		if denied.Code != "E-REQ-006" {
			t.Fatalf("unconfirmed %s returned %s", resolution, denied.Code)
		}
	}
	f.waitHeldShiftQuiescent(incident)
	key := f.seedS3TOTP()
	defer clear(key)
	plan := prod.plan(path, r2Config{"baseGeneration": 1, "resolution": "retry", "reason": "retry the same edge effect"})
	headers := prod.s3ApplyHeaders(plan, incident, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	var applied server.Operation
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 202, &applied, headers)
	f.waitWithin(30*time.Second, "the retry resolution dispatches the parent stage", func() bool {
		var phase string
		f.query(`SELECT phase::text FROM operations WHERE id=$1`, &phase, applied.Metadata.Uid.String())
		if phase == "Failed" {
			t.Fatal("the applied resolution failed to resume the parent")
		}
		return phase == "Succeeded"
	})
	f.waitR4Rollout(incident)
	var sameEffect bool
	f.query(`SELECT count(*)=2 AND count(DISTINCT i.attempt)=2 AND count(DISTINCT i.work_digest)=1
    AND count(DISTINCT i.resource_fence)=1 AND count(DISTINCT i.resource_generation)=1
    AND EXISTS (SELECT FROM work_receipts r WHERE r.operation_id=$1 AND r.step_no=2 AND r.attempt=2 AND r.phase='Completed')
FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.step_no=2`, &sameEffect, incident)
	if !sameEffect {
		t.Fatal("retry did not sign and settle the same effect on attempt 2")
	}
	f.assertR4Shift(edge, incident, r4EdgeRoute, r4EdgeHost, 2, 3)
}

func TestProductDockerRiskRetryIssuesIndependentShift(t *testing.T) {
	f, edge, _, first, second := startR4DockerFixture(t, false, false)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("held-changed-shift", 6)
	appID := app.Metadata.Uid.String()
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	initial, healthy := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	fixture.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	operation, _ := fixture.deploy(app, intake, artifactKey, second)
	parent := operation.Metadata.Uid.String()
	f.sql(`WITH reserved AS (UPDATE host_reservations SET host=$2 WHERE route_id=$1)
UPDATE routes SET host=$2,route_generation=route_generation+1 WHERE id=$1`, r4EdgeRoute, r4AliasHost)
	defer func() {
		if t.Failed() {
			var state string
			f.query(`SELECT concat_ws(' ',o.phase,o.reason,route.route_generation,route.observed_generation,p.sanitized_diff,
  (SELECT jsonb_agg(j.errors) FROM codename_queue.river_job j WHERE j.args->>'operation_id'=o.id::text))
FROM operations o JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id)
JOIN routes route ON (route.org_id,route.application_id)=(o.org_id,o.subject_id) WHERE o.id=$1`, &state, parent)
			t.Logf("changed Shift state: %s", state)
		}
	}()
	f.waitWithin(85*time.Second, "the changed route effect holds Shift before issuing work", func() bool {
		var held bool
		f.query(`SELECT phase='Held' AND reason='risk-escalated' FROM operations WHERE id=$1`, &held, parent)
		return held
	})
	var reviewedAt time.Time
	f.query(`SELECT clock_timestamp()`, &reviewedAt)
	f.waitWithin(20*time.Second, "the held Shift keeps collecting fresh signed readiness", func() bool {
		var ready bool
		f.query(`SELECT EXISTS (SELECT FROM rollout_workload_evidence WHERE operation_id=$1 AND observed_at>$2)`, &ready, parent, reviewedAt)
		return ready
	})
	prod := f.heldProductREST()
	assertChangedShiftReviewBoundaries(t, prod, parent, appID)
	checkHeldChoice(prod, parent, "skip", 201, "")
	checkHeldChoice(prod, parent, "rollback", 201, "")
	plan := checkHeldChoice(prod, parent, "retry", 201, "")
	var denied server.Problem
	prod.call(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 403, &denied)
	if denied.Code != "E-AUTH-003" {
		t.Fatalf("changed effect without approval proof returned %s", denied.Code)
	}
	key := f.seedS3TOTP()
	defer clear(key)
	headers := prod.s3ApplyHeaders(plan, parent, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	edge.disconnect()
	var child server.Operation
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 202, &child, headers)
	childID := child.Metadata.Uid.String()
	assertHeldMatrixAppBlocked(t, prod, &app, healthy)
	edge.reconnect()
	f.waitR4Rollout(childID)
	f.waitR4Rollout(parent)
	var independent bool
	f.query(`SELECT c.phase='Succeeded' AND c.finished_at IS NOT NULL AND c.release_id=p.release_id
  AND NOT EXISTS (SELECT FROM step_signing_intents i WHERE i.operation_id=p.id AND i.authorized_action='ApplyRoute')
  AND 1=(SELECT count(*) FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
         JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no)
         WHERE i.operation_id=c.id AND i.authorized_action='ApplyRoute' AND i.attempt=1 AND r.phase='Completed')
FROM operations c JOIN operations p ON (p.org_id,p.id)=(c.org_id,c.subject_id) WHERE (c.id,p.id)=($1,$2)`,
		&independent, childID, parent)
	if !independent {
		t.Fatal("the changed effect did not settle on a separate first-attempt step")
	}
	f.assertR4Shift(edge, childID, r4EdgeRoute, r4AliasHost, 2, 5)
	f.waitR4Rollout(applyHeldMatrixRevision(prod, &app, healthy))
}

func assertChangedShiftReviewBoundaries(t *testing.T, api r4REST, parent, app string) {
	t.Helper()
	f := api.f
	var checkpoint, original string
	f.query(`SELECT id::text FROM domain_events WHERE event_type='example.codename.release.checkpoint'
AND source='application/' || $1 ORDER BY occurred_at DESC,id DESC LIMIT 1`, &checkpoint, app)
	f.query(`SELECT payload::text FROM domain_events WHERE id=$1`, &original, checkpoint)
	for _, boundary := range []struct{ field, value string }{
		{"RouteShiftIndex", "1"}, {"Receipt", "{}"},
	} {
		t.Logf("changed Shift boundary: %s", boundary.field)
		f.sql(`UPDATE domain_events SET payload=jsonb_set(payload,ARRAY['Run','Current',$2],$3::jsonb)
WHERE id=$1`, checkpoint, boundary.field, boundary.value)
		assertChangedShiftCanStop(api, parent)
		f.sql(`UPDATE domain_events SET payload=$2::jsonb WHERE id=$1`, checkpoint, original)
	}
	t.Log("changed Shift boundary: rollback parent")
	f.sql(`UPDATE operations SET action='planReleaseRollback' WHERE id=$1`, parent)
	assertChangedShiftCanStop(api, parent)
	f.sql(`UPDATE operations SET action='planAppDeploy' WHERE id=$1`, parent)
}

func assertChangedShiftCanStop(api r4REST, parent string) {
	checkHeldChoice(api, parent, "retry", 422, "E-REQ-006")
	checkHeldChoice(api, parent, "skip", 201, "")
	checkHeldChoice(api, parent, "rollback", 201, "")
}

func TestProductDockerHeldRouteRejectsOlderEdgeRetry(t *testing.T) {
	f, _, incident, _ := startUnknownEdgeResult(t, true)
	f.waitHeldShiftQuiescent(incident)
	prod := f.heldProductREST()
	var denied server.Problem
	prod.call(http.MethodPost, "/api/v1/operations/"+incident+"/resolve-held/plan",
		r2Config{"baseGeneration": 1, "resolution": "retry", "reason": "review retry on the earlier edge version"}, "", 422, &denied)
	if denied.Code != "E-AGENT-002" {
		t.Fatalf("the edge below the retry minor returned %s", denied.Code)
	}
}

func TestProductDockerHeldRouteReplacementAdmitsOnlyStop(t *testing.T) {
	f, edge, incident, _ := startUnknownEdgeResult(t, false)
	const replacement = "00000000-0000-4000-8000-0000000000ab"
	edge.replace(replacement)
	prod := f.heldProductREST()
	path := "/api/v1/operations/" + incident + "/resolve-held/plan"
	request := r2Config{"baseGeneration": 1, "reason": "review the replaced edge"}
	for _, resolution := range []string{"retry", "skip", "rollback"} {
		request["resolution"] = resolution
		var denied server.Problem
		prod.call(http.MethodPost, path, request, "", 422, &denied)
		if denied.Code != "E-REQ-006" {
			t.Fatalf("before quiescence %s returned %s", resolution, denied.Code)
		}
	}
	f.waitHeldShiftQuiescent(incident)
	request["resolution"] = "retry"
	var denied server.Problem
	prod.call(http.MethodPost, path, request, "", 422, &denied)
	if denied.Code != "E-REQ-006" {
		t.Fatalf("the replaced edge allowed a same-key retry: %s", denied.Code)
	}
	for _, resolution := range []string{"skip", "rollback"} {
		request["resolution"] = resolution
		prod.plan(path, request)
	}
}

func TestProductDockerHeldRouteQuarantineAdmitsStop(t *testing.T) {
	f, edge, incident, app := startUnknownEdgeResult(t, false)
	edge.disconnect()
	f.quarantineHeldEdge()
	f.waitHeldShiftQuiescent(incident)
	prod := f.heldProductREST()
	path := "/api/v1/operations/" + incident + "/resolve-held/plan"
	var denied server.Problem
	prod.call(http.MethodPost, path, r2Config{"baseGeneration": 1, "resolution": "retry", "reason": "the old edge is quarantined"}, "", 422, &denied)
	if denied.Code != "E-REQ-006" {
		t.Fatalf("the quarantined edge retry returned %s", denied.Code)
	}
	plan := prod.plan(path, r2Config{"baseGeneration": 1, "resolution": "skip", "reason": "the old edge is quarantined"})
	approval := approveHeldStop(t, f.restApprover(2), plan, app)
	key := f.seedS3TOTP()
	defer clear(key)
	headers := prod.heldApplyHeaders(plan, incident, approval, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	var accepted server.Operation
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{"approvalRef": approval}, strconv.Quote(plan.Status.Digest), 202, &accepted, headers)
	f.waitWithin(25*time.Second, "the worker checks the quarantine with the signer and finishes the held operation", func() bool {
		var stopped bool
		f.query(`SELECT phase='PartiallyApplied' AND finished_at IS NOT NULL FROM operations WHERE id=$1`, &stopped, incident)
		return stopped
	})
}

func (f *r2Fixture) quarantineHeldEdge() {
	f.t.Helper()
	f.sql(`INSERT INTO agent_identity_quarantines (installation_id,org_id,agent_id,trust_generation,enrollment_generation,
  previous_certificate_fingerprint,previous_remote_address,incoming_certificate_fingerprint,incoming_remote_address)
SELECT $1,a.org_id,a.id,a.trust_generation,a.enrollment_generation,sha256('previous certificate'),
  '192.0.2.1',sha256('incoming certificate'),'192.0.2.2' FROM agents a WHERE (a.org_id,a.id)=($2,$3)`, r2Installation, r2Org, r4EdgeAgent)
}

func startUnknownEdgeResult(t *testing.T, configuredEdge bool) (*r2Fixture, r4Edge, string, server.Application) {
	t.Helper()
	f, edge, _, first, second := startR4DockerFixture(t, configuredEdge, false)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("held-route-retry", 0)
	appID := app.Metadata.Uid.String()
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	initial, _ := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	f.assertR4Shift(edge, initial.Metadata.Uid.String(), r4EdgeRoute, r4EdgeHost, 2, 2)

	stage := filepath.Join(f.root, "r4-edge", "stage")
	check(t, os.Rename(stage, stage+"-held"))
	fixture.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	operation, _ := fixture.deploy(app, intake, artifactKey, second)
	incident := operation.Metadata.Uid.String()
	f.wait("an edge error leaves the signed rollout held", func() bool {
		var held bool
		f.query(`SELECT EXISTS (SELECT FROM operations o JOIN work_receipts r ON (r.org_id,r.operation_id)=(o.org_id,o.id)
WHERE o.id=$1 AND o.phase='Held' AND o.reason='result-unknown' AND r.step_no=2 AND r.phase='ResultUnknown')`, &held, incident)
		return held
	})
	check(t, os.Rename(stage+"-held", stage))

	return f, edge, incident, app
}

func (f *r2Fixture) waitHeldShiftQuiescent(operation string) {
	f.t.Helper()
	f.waitWithin(75*time.Second, "the signed attempt is quiescent", func() bool {
		var expired bool
		f.query(`SELECT expires_at + interval '35 seconds' <= now() FROM step_signing_intents
WHERE operation_id=$1 AND step_no=2 AND attempt=1`, &expired, operation)
		return expired
	})
}

func TestProductDockerLateShiftReceiptResumesRollout(t *testing.T) {
	f, edge, operation, file, cut := startProductHeldShift(t)
	applied := must(os.Stat(file)).ModTime()
	f.waitWithin(95*time.Second, "the edge stays disconnected for 90 seconds", func() bool {
		return time.Since(cut) >= 90*time.Second
	})
	prod := f.heldProductREST()
	path := "/api/v1/operations/" + operation + "/resolve-held/plan"
	plan := prod.plan(path, r2Config{"baseGeneration": 1, "resolution": "retry", "reason": "review before the previous receipt arrives"})
	f.delayReadinessUntilDrain()
	f.allowEdgeCompletion()
	edge.reconnect()
	assertEarlierShiftCompleted(t, f, edge, operation, file, applied, 1)
	key := f.seedS3TOTP()
	defer clear(key)
	headers := prod.s3ApplyHeaders(plan, operation, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	var denied server.Problem
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 409, &denied, headers)
	if denied.Code != "E-PLAN-003" {
		t.Fatalf("the earlier plan remained applicable after the receipt: %s", denied.Code)
	}
}

func (f *r2Fixture) delayReadinessUntilDrain() {
	f.t.Helper()
	f.sql(`CREATE FUNCTION held_fixture_delay_readiness() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM step_signing_intents i
        WHERE (i.org_id,i.operation_id,i.authorized_action)=(NEW.org_id,NEW.operation_id,'RetireRevision')) THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER held_fixture_delay_readiness BEFORE INSERT ON rollout_workload_evidence
FOR EACH ROW EXECUTE FUNCTION held_fixture_delay_readiness();`)
}

func TestProductDockerHistoryUnlockReconcilesRecordedShift(t *testing.T) {
	f, edge, operation, file, _ := startProductHeldShift(t)
	applied := must(os.Stat(file)).ModTime()
	f.sql(`UPDATE installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed' WHERE id=$1`, r2Installation)
	api := f.heldProductREST()
	for _, choice := range []string{"retry", "skip", "rollback"} {
		checkHeldChoice(api, operation, choice, 409, "E-PLAN-003")
	}
	f.replayCapturedEdgeCompletion(operation)
	f.waitForCapturedEdgeReceipt(operation)
	var held bool
	f.query(`SELECT phase='Held' AND reason='result-unknown' FROM operations WHERE id=$1`, &held, operation)
	if !held {
		t.Fatal("the reports-only worker advanced the rollout")
	}
	f.sql(`UPDATE installations SET issuance_locked=false,issuance_lock_reason=NULL WHERE id=$1`, r2Installation)
	// The disconnected edge cannot send another completion during reconciliation.
	f.waitWithin(35*time.Second, "the worker settles the recorded Shift after unlock", func() bool {
		var settled bool
		f.query(`SELECT EXISTS (SELECT FROM operation_steps WHERE operation_id=$1 AND step_no=2 AND completed_at IS NOT NULL)`, &settled, operation)
		return settled
	})
	f.waitR4Rollout(operation)
	f.assertR4Shift(edge, operation, r4EdgeRoute, r4EdgeHost, 2, 3)
	var audits int
	f.query(`SELECT count(*) FROM audit_events WHERE operation_id=$1 AND action='operation.result-confirmed'`, &audits, operation)
	if audits != 1 || !must(os.Stat(file)).ModTime().Equal(applied) {
		t.Fatal("history unlock must confirm the existing effect once")
	}
}

func TestProductDockerAppliedHeldStopRecordsLateCompletion(t *testing.T) {
	for _, resolution := range []string{"skip", "rollback"} {
		t.Run(resolution, func(t *testing.T) { testAppliedHeldStopReceipt(t, resolution) })
	}
}

func testAppliedHeldStopReceipt(t *testing.T, resolution string) {
	t.Helper()
	f, _, operation, _, _ := startProductHeldShift(t)
	f.quarantineHeldEdge()
	f.waitHeldShiftQuiescent(operation)
	prod := f.heldProductREST()
	var appID string
	f.query(`SELECT subject_id::text FROM operations WHERE id=$1`, &appID, operation)
	var app server.Application
	prod.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	plan := prod.plan("/api/v1/operations/"+operation+"/resolve-held/plan",
		r2Config{"baseGeneration": 1, "resolution": resolution, "reason": "stop after quarantining the old edge"})
	approval := approveHeldStop(t, f.restApprover(2), plan, app)
	key := f.seedS3TOTP()
	defer clear(key)
	headers := prod.heldApplyHeaders(plan, operation, approval, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	f.blockHeldStopProjection()
	var accepted server.Operation
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{"approvalRef": approval}, strconv.Quote(plan.Status.Digest), 202, &accepted, headers)
	f.replayCapturedEdgeCompletion(operation)
	f.waitForCapturedEdgeReceipt(operation)
	f.sql(`DROP TRIGGER held_fixture_block_stop_projection ON operations`)
	f.waitWithin(25*time.Second, "the applied stop preserves the parent outcome after receipt replay", func() bool {
		var unchanged bool
		f.query(`SELECT o.phase='PartiallyApplied' AND o.finished_at IS NOT NULL AND s.completed_at IS NULL
  AND NOT EXISTS (SELECT FROM audit_events a WHERE a.operation_id=o.id AND a.action='operation.result-confirmed')
FROM operations o JOIN operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
WHERE o.id=$1 AND s.step_no=2`, &unchanged, operation)
		return unchanged
	})
}

func (f *r2Fixture) blockHeldStopProjection() {
	f.t.Helper()
	f.sql(`CREATE FUNCTION held_fixture_block_stop_projection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.phase='Held' AND NEW.phase IN ('PartiallyApplied','Cancelled') THEN
        RAISE EXCEPTION 'held fixture delays stop projection';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER held_fixture_block_stop_projection BEFORE UPDATE OF phase ON operations
FOR EACH ROW EXECUTE FUNCTION held_fixture_block_stop_projection();`)
}

func (f *r2Fixture) replayCapturedEdgeCompletion(operation string) {
	f.t.Helper()
	f.allowEdgeCompletion()
	f.sql(`INSERT INTO receipt_inbox(org_id,frame)
SELECT $1, frame FROM held_fixture_discarded_completion WHERE operation_id=$2`, r2Org, operation)
}

func (f *r2Fixture) waitForCapturedEdgeReceipt(operation string) {
	f.t.Helper()
	f.waitWithin(30*time.Second, "the worker verifies the captured original completion", func() bool {
		var recorded bool
		f.query(`SELECT EXISTS (SELECT FROM work_receipts WHERE operation_id=$1 AND step_no=2 AND phase='Completed')`, &recorded, operation)
		return recorded
	})
}

func TestProductDockerHeldRetrySettlesEarlierCompletion(t *testing.T) {
	for _, afterSigning := range []bool{false, true} {
		t.Run(map[bool]string{false: "BeforeRelease", true: "AfterSigning"}[afterSigning], func(t *testing.T) {
			f, edge, operation, file, _ := startProductHeldShift(t)
			applied := must(os.Stat(file)).ModTime()
			if !afterSigning {
				f.blockEdgeRetryLease()
			}
			f.applyProductHeldRetry(operation)
			attempt := 1
			if afterSigning {
				attempt = 2
				f.waitForHeldRetrySignature(operation)
			}
			f.allowEdgeCompletion()
			edge.reconnect()
			assertEarlierShiftCompleted(t, f, edge, operation, file, applied, attempt)
		})
	}
}

func (f *r2Fixture) waitForHeldRetrySignature(operation string) {
	f.t.Helper()
	defer func() {
		if !f.t.Failed() || f.ctx.Err() != nil {
			return
		}
		var state string
		f.query(`SELECT concat_ws(' ',o.phase,o.reason,
  (SELECT jsonb_agg(jsonb_build_object('attempt',i.attempt,'signed',e.signed_at IS NOT NULL)) FROM step_signing_intents i
     LEFT JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no) WHERE i.operation_id=o.id AND i.step_no=2),
  (SELECT jsonb_agg(jsonb_build_object('state',j.state,'errors',j.errors)) FROM codename_queue.river_job j
     WHERE j.kind='operation.step' AND j.args->>'operation_id'=o.id::text AND j.args->>'step_no'='2'))
FROM operations o WHERE o.id=$1`, &state, operation)
		f.t.Logf("retry stage state: %s", state)
	}()
	f.waitWithin(45*time.Second, "attempt 2 is signed while the edge is disconnected", func() bool {
		var signed int
		f.query(`SELECT count(*) FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.step_no=2 AND i.attempt=2`, &signed, operation)
		return signed == 1
	})
}

func startProductHeldShift(t *testing.T) (*r2Fixture, r4Edge, string, string, time.Time) {
	t.Helper()
	f, edge, _, first, second := startR4DockerFixture(t, false, false)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("held-shift-receipt", 0)
	appID := app.Metadata.Uid.String()
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	initial, _ := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	file := filepath.Join(f.root, "r4-edge", "dynamic", "route-"+r4EdgeRoute+".yml")
	previous := must(os.Stat(file)).ModTime()
	f.dropEdgeCompletion()
	fixture.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	pending, _ := fixture.deploy(app, intake, artifactKey, second)
	operation := pending.Metadata.Uid.String()
	f.waitWithin(45*time.Second, "the edge applied Shift while its completion receipt was dropped", func() bool {
		var dropped bool
		f.query(`SELECT EXISTS (SELECT FROM held_fixture_discarded_completion WHERE operation_id=$1)`, &dropped, operation)
		return dropped && must(os.Stat(file)).ModTime().After(previous)
	})
	edge.disconnect()
	cut := time.Now()
	f.waitWithin(100*time.Second, "the disconnected Shift is held with its durable completion unconfirmed", func() bool {
		var held bool
		f.query(`SELECT o.phase='Held' AND o.reason='result-unknown' AND EXISTS (
    SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(o.org_id,o.id,2) AND r.phase='Accepted'
) AND NOT EXISTS (SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(o.org_id,o.id,2) AND r.phase='Completed')
FROM operations o WHERE o.id=$1`, &held, operation)
		return held
	})
	return f, edge, operation, file, cut
}

func assertEarlierShiftCompleted(t *testing.T, f *r2Fixture, edge r4Edge, operation, file string, applied time.Time, attempt int) {
	t.Helper()
	f.waitWithin(35*time.Second, "reconnected node replays and settles the previous completion", func() bool {
		var confirmed bool
		f.query(`SELECT EXISTS (SELECT FROM operation_steps s JOIN work_receipts r USING (org_id,operation_id,step_no)
WHERE s.operation_id=$1 AND s.step_no=2 AND s.attempt=$2 AND s.completed_at IS NOT NULL AND r.phase='Completed')`, &confirmed, operation, attempt)
		return confirmed
	})
	f.waitR4Rollout(operation)
	f.assertR4Shift(edge, operation, r4EdgeRoute, r4EdgeHost, 2, 3)
	var singleConfirmation bool
	f.query(`SELECT (SELECT count(*)=1 AND min(attempt)=1 FROM work_receipts WHERE operation_id=$1 AND step_no=2 AND phase='Completed')
    AND (SELECT count(*)=1 AND min((safe_fields->>'settled_attempt')::integer)=$2
         FROM audit_events WHERE operation_id=$1 AND action='operation.result-confirmed')
    AND (SELECT count(*) FROM step_signing_intents WHERE operation_id=$1 AND step_no=2)=$2::integer
    AND EXISTS (SELECT FROM work_receipts r JOIN agent_progress_checkpoints c USING (org_id,agent_id)
          WHERE r.operation_id=$1 AND r.step_no=2 AND r.phase='Completed' AND c.counter>=r.report_counter)`, &singleConfirmation, operation, attempt)
	if !singleConfirmation || !must(os.Stat(file)).ModTime().Equal(applied) {
		t.Fatal("replaying the completion did not preserve the single effect and confirmation")
	}
}

func (f *r2Fixture) heldProductREST() r4REST {
	f.t.Helper()
	prod := r4REST{f: f, address: "http://" + f.api, bearer: f.seedR4RESTSession(f.identityKey[:], r2ID(r2Installation)),
		client: &http.Client{Timeout: 5 * time.Second}}
	f.t.Cleanup(prod.client.CloseIdleConnections)
	return prod
}

func (f *r2Fixture) applyProductHeldRetry(operation string) {
	f.t.Helper()
	prod := f.heldProductREST()
	key := f.seedS3TOTP()
	defer clear(key)
	path := "/api/v1/operations/" + operation + "/resolve-held/plan"
	plan := prod.plan(path, r2Config{"baseGeneration": 1, "resolution": "retry", "reason": "resume the same recorded shift"})
	headers := prod.s3ApplyHeaders(plan, operation, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	var applied server.Operation
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 202, &applied, headers)
	f.waitWithin(25*time.Second, "the reviewed retry resumed the held operation", func() bool {
		var phase string
		f.query(`SELECT phase::text FROM operations WHERE id=$1`, &phase, applied.Metadata.Uid.String())
		return phase == "Succeeded"
	})
}

func (f *r2Fixture) blockEdgeRetryLease() {
	f.t.Helper()
	f.sql(`CREATE FUNCTION held_fixture_block_retry_lease() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.step_no=2 AND NEW.attempt>OLD.attempt AND OLD.attempt>0 THEN
        RAISE EXCEPTION 'held fixture blocks the next lease';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER held_fixture_block_retry_lease BEFORE UPDATE ON operation_steps
FOR EACH ROW EXECUTE FUNCTION held_fixture_block_retry_lease();`)
}

func (f *r2Fixture) dropEdgeCompletion() {
	f.t.Helper()
	// The frame's protobuf work_digest (field 4) is followed by receipt_phase (field 5).
	f.sql(`CREATE TABLE held_fixture_discarded_completion (operation_id uuid PRIMARY KEY, frame bytea NOT NULL);
CREATE FUNCTION held_fixture_drop_edge_completion() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, codename AS $$
BEGIN
    INSERT INTO held_fixture_discarded_completion(operation_id,frame)
    SELECT i.operation_id,NEW.frame FROM step_signing_intents i WHERE (i.org_id,i.step_no,i.authorized_action)=(NEW.org_id,2,'ApplyRoute')
      AND position(decode('2220','hex') || i.work_digest::bytea || decode('2802','hex') IN NEW.frame)>0
    ON CONFLICT (operation_id) DO UPDATE SET frame=excluded.frame;
    IF FOUND THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER held_fixture_drop_edge_completion BEFORE INSERT ON receipt_inbox
FOR EACH ROW EXECUTE FUNCTION held_fixture_drop_edge_completion();`)
}

func (f *r2Fixture) allowEdgeCompletion() {
	f.t.Helper()
	f.sql(`DROP TRIGGER held_fixture_drop_edge_completion ON receipt_inbox`)
}

func TestProductDockerCancelAfterPrepareAdmitsRollback(t *testing.T) {
	f, _, _, first, second := startR4DockerFixture(t, false, false)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("cancel-prepared", 20)
	appID := app.Metadata.Uid.String()
	appPath := r4RESTEnv + "/applications/" + appID
	initial, healthy := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	fixture.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	pending, _ := fixture.deploy(app, intake, artifactKey, second)
	operation := pending.Metadata.Uid.String()
	f.waitWithin(60*time.Second, "the node completed Prepare before cancellation", func() bool {
		var prepared bool
		f.query(`SELECT EXISTS (SELECT FROM operation_steps s JOIN work_receipts r USING (org_id,operation_id,step_no)
WHERE s.operation_id=$1 AND s.step_no=0 AND s.completed_at IS NOT NULL AND r.phase='Completed')`, &prepared, operation)
		return prepared
	})
	fixture.apply(fixture.plan("/api/v1/operations/"+operation+"/cancel/plan", r2Config{"baseGeneration": 1}))
	f.waitWithin(30*time.Second, "cancellation stops the rollout after its completed effect", func() bool {
		var stopped bool
		f.query(`SELECT phase='PartiallyApplied' AND finished_at IS NOT NULL FROM operations WHERE id=$1`, &stopped, operation)
		return stopped
	})
	var placement string
	f.query(`SELECT id::text FROM placements WHERE application_id=$1`, &placement, appID)
	fixture.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	fixture.apply(fixture.plan(appPath+"/releases/rollback/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": placement, "revisionRef": healthy.String(),
	}))
}

func TestProductDockerHeldRouteUsesConnectedJournalProof(t *testing.T) {
	t.Run("matching", func(t *testing.T) { testHeldConnectedProof(t, false) })
	t.Run("forged report", func(t *testing.T) { testHeldConnectedProof(t, true) })
}

func testHeldConnectedProof(t *testing.T, forged bool) {
	t.Helper()
	f, _, _, first, second := startR4DockerFixture(t, false, false)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("held-connected-proof", 0)
	appID := app.Metadata.Uid.String()
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	initial, _ := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	var session string
	f.query(`SELECT active_session_id::text FROM agent_progress_checkpoints WHERE agent_id=$1`, &session, r4EdgeAgent)
	f.pauseEdgeDeliveryAndProof()
	fixture.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	held, _ := fixture.deploy(app, intake, artifactKey, second)
	operation := held.Metadata.Uid.String()
	f.waitUndeliveredShift(operation)
	if forged {
		f.sql(`DROP POLICY held_fixture_drop_delivery ON signed_envelopes`)
		f.corruptEdgeAcceptance()
		other := fixture.declareApplication("held-invalid-evidence", 0)
		f.seedR4EdgeRoute(other.Metadata.Uid.String(), r4AliasRoute, r4AliasHost)
		fixture.deploy(other, intake, artifactKey, second)
		f.waitWithin(55*time.Second, "the worker audits the modified edge receipt", func() bool {
			var denied bool
			f.query(`SELECT EXISTS (SELECT FROM audit_events WHERE action='agent.receipt' AND result='denied'
  AND safe_fields->>'code'='E-AGENT-003')`, &denied)
			return denied
		})
	}
	prod := f.heldProductREST()
	path := "/api/v1/operations/" + operation + "/resolve-held/plan"
	request := r2Config{"baseGeneration": 1, "resolution": "skip", "reason": "review the missing envelope"}
	var denied server.Problem
	prod.call(http.MethodPost, path, request, "", 422, &denied)
	if denied.Code != "E-REQ-006" {
		t.Fatalf("the missing journal proof returned %s", denied.Code)
	}
	f.sql(`DROP TRIGGER held_fixture_pause_proof ON agent_progress_checkpoints`)
	if forged {
		f.assertUnconfirmedEdgeJournal(t, prod, path, request, operation)
		return
	}
	f.waitWithin(25*time.Second, "the same connection proves its journal after intent expiry", func() bool {
		var proved bool
		f.query(`SELECT EXISTS (SELECT FROM agent_progress_checkpoints c JOIN step_signing_intents i
ON (i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)=(c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)
WHERE i.operation_id=$1 AND i.step_no=2 AND c.active_session_id=$2 AND c.journal_proven_at > i.expires_at + interval '5 seconds')`, &proved, operation, session)
		return proved
	})
	prod.plan(path, request)
}

func (f *r2Fixture) corruptEdgeAcceptance() {
	f.t.Helper()
	// Corrupt the first byte of the digest covered by the node's signature.
	f.sql(`CREATE FUNCTION held_fixture_corrupt_edge_acceptance() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, codename AS $$
DECLARE digest_start integer;
BEGIN
    SELECT position(decode('2220','hex') || i.work_digest::bytea || decode('2801','hex') IN NEW.frame)+1
    INTO digest_start FROM step_signing_intents i
    WHERE (i.org_id,i.step_no,i.authorized_action)=(NEW.org_id,2,'ApplyRoute')
      AND position(decode('2220','hex') || i.work_digest::bytea || decode('2801','hex') IN NEW.frame)>0
    LIMIT 1;
    IF digest_start IS NOT NULL THEN
        NEW.frame=set_byte(NEW.frame,digest_start,get_byte(NEW.frame,digest_start)#1);
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER held_fixture_corrupt_edge_acceptance BEFORE INSERT ON receipt_inbox
FOR EACH ROW EXECUTE FUNCTION held_fixture_corrupt_edge_acceptance();`)
}

func (f *r2Fixture) assertUnconfirmedEdgeJournal(t *testing.T, prod r4REST, path string, request r2Config, operation string) {
	t.Helper()
	var checkpoint int64
	f.query(`SELECT counter::bigint FROM agent_progress_checkpoints WHERE agent_id=$1`, &checkpoint, r4EdgeAgent)
	started := time.Now()
	f.waitWithin(23*time.Second, "the unverified report still blocks confirmation after another heartbeat interval", func() bool {
		return time.Since(started) >= 18*time.Second
	})
	var stillUnproved bool
	f.query(`SELECT c.counter=$2 AND c.journal_proven_at<=i.expires_at+interval '5 seconds'
FROM agent_progress_checkpoints c JOIN step_signing_intents i
ON (i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)=(c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)
WHERE i.operation_id=$1 AND i.step_no=2`, &stillUnproved, operation, checkpoint)
	if !stillUnproved {
		t.Fatal("the rejected report advanced the confirmation checkpoint")
	}
	var denied server.Problem
	prod.call(http.MethodPost, path, request, "", 422, &denied)
	if denied.Code != "E-REQ-006" {
		t.Fatalf("the journal gap returned %s", denied.Code)
	}
}

func (f *r2Fixture) pauseEdgeDeliveryAndProof() {
	f.t.Helper()
	// Pending delivery polls this table as signer. The worker and signing transaction
	// still see the signed row, so the acknowledgement window and operation can expire.
	f.sql(`CREATE POLICY held_fixture_drop_delivery ON signed_envelopes AS RESTRICTIVE FOR SELECT TO codename_signer
USING (step_no<>2 OR current_query() NOT LIKE '%ORDER BY signed.signed_at, intent.operation_id, intent.step_no LIMIT 1%');
CREATE FUNCTION held_fixture_pause_proof() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM step_signing_intents i WHERE (i.org_id,i.agent_id,i.step_no,i.authorized_action)=
        (NEW.org_id,NEW.agent_id,2,'ApplyRoute')) THEN
        NEW.journal_proven_counter=OLD.journal_proven_counter;
        NEW.journal_proven_at=OLD.journal_proven_at;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER held_fixture_pause_proof BEFORE UPDATE OF journal_proven_at ON agent_progress_checkpoints
FOR EACH ROW EXECUTE FUNCTION held_fixture_pause_proof();`)
}

func (f *r2Fixture) waitUndeliveredShift(operation string) {
	f.t.Helper()
	f.waitWithin(100*time.Second, "an undelivered, quiescent Shift is held", func() bool {
		var unknown bool
		f.query(`SELECT EXISTS (SELECT FROM operations o JOIN step_signing_intents i ON (i.org_id,i.operation_id)=(o.org_id,o.id)
JOIN signed_envelopes e ON (e.org_id,e.operation_id,e.step_no,e.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
WHERE o.id=$1 AND o.phase='Held' AND o.reason='result-unknown' AND i.step_no=2
  AND i.expires_at + interval '35 seconds' <= now()
  AND NOT EXISTS (SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(i.org_id,i.operation_id,i.step_no)))`, &unknown, operation)
		return unknown
	})
}

func TestProductDockerHeldRouteUsesReconnectedJournalProof(t *testing.T) {
	for _, resolution := range []string{"skip", "rollback"} {
		t.Run(resolution, func(t *testing.T) { testHeldRouteReconnectedProof(t, resolution) })
	}
}

func testHeldRouteReconnectedProof(t *testing.T, resolution string) {
	t.Helper()
	f, edge, _, first, second := startR4DockerFixture(t, false, false)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("held-route-proof", 0)
	appID := app.Metadata.Uid.String()
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	initial, healthy := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	f.assertR4Shift(edge, initial.Metadata.Uid.String(), r4EdgeRoute, r4EdgeHost, 2, 2)

	edge.disconnect()
	fixture.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	held, desired := fixture.deploy(app, intake, artifactKey, second)
	operation := held.Metadata.Uid.String()
	f.waitUndeliveredShift(operation)
	prod := f.heldProductREST()
	path := "/api/v1/operations/" + operation + "/resolve-held/plan"
	for _, resolution := range []string{"skip", "rollback"} {
		var denied server.Problem
		prod.call(http.MethodPost, path, r2Config{"baseGeneration": 1, "resolution": resolution, "reason": "confirm undelivered shift"}, "", 422, &denied)
		if denied.Code != "E-REQ-006" {
			t.Fatalf("without journal proof %s returned %s", resolution, denied.Code)
		}
	}

	edge.reconnect()
	f.waitWithin(45*time.Second, "a signed heartbeat proves the journal after the unused envelope expired", func() bool {
		var proved bool
		f.query(`SELECT EXISTS (SELECT FROM agent_progress_checkpoints c JOIN step_signing_intents i
ON (i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)=(c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)
WHERE i.operation_id=$1 AND i.step_no=2 AND c.journal_proven_at > i.expires_at + interval '5 seconds')`, &proved, operation)
		return proved
	})
	rollback := r2Config{"baseGeneration": 1, "resolution": "rollback", "reason": "confirm undelivered shift"}
	assertHeldRollbackRejectsRevokedSecret(t, f, prod, path, rollback, healthy)
	rollbackPlan := prod.plan(path, rollback)
	skip := prod.plan(path, r2Config{"baseGeneration": 1, "resolution": "skip", "reason": "confirm undelivered shift"})
	plan := skip
	if resolution == "rollback" {
		plan = rollbackPlan
	}
	approval := approveHeldStop(t, f.restApprover(2), plan, app)
	key := f.seedS3TOTP()
	defer clear(key)
	applyProof := prod.heldApplyHeaders(plan, operation, approval, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	var accepted server.Operation
	prod.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{"approvalRef": approval}, strconv.Quote(plan.Status.Digest), 202, &accepted, applyProof)
	f.waitWithin(30*time.Second, "the approved resolution stops the held rollout", func() bool {
		var stopped bool
		f.query(`SELECT phase='PartiallyApplied' AND finished_at IS NOT NULL FROM operations WHERE id=$1`, &stopped, operation)
		return stopped
	})
	if resolution == "rollback" {
		f.waitR4Rollout(accepted.Metadata.Uid.String())
	}
	prod.call(http.MethodGet, r4RESTEnv+"/applications/"+appID, nil, "", http.StatusOK, &app)
	prod.apply(prod.plan(r4RESTEnv+"/applications/"+appID+"/releases/plan",
		r2Config{"baseGeneration": app.Metadata.Generation, "revisionRef": desired.String()}))
}

func approveHeldStop(t *testing.T, approver *r2RESTApprover, plan server.ChangePlan, app server.Application) string {
	t.Helper()
	path := "/api/v1/organizations/" + r2Org + "/approvals"
	var approvals server.ApprovalPage
	approver.call(approver.sessions[0], http.MethodGet, path, nil, 200, &approvals)
	for _, row := range approvals.Items {
		if row.Spec.PlanRef != plan.Metadata.Uid {
			continue
		}
		approval := row.Metadata.Uid.String()
		digest := must(hex.DecodeString(strings.TrimPrefix(plan.Status.Digest, "sha256:")))
		session, proof := approver.stepUpScopedAction("approveApproval", r2Org, approval, work.Digest(digest),
			app.Metadata.Project.String(), app.Metadata.Environment.String())
		var result server.Approval
		approver.sendAndDecode(session, http.MethodPost, path+"/"+approval+"/approve", r2Config{}, 200, &result,
			map[string]string{"If-Match": strconv.Quote(plan.Status.Digest), "Codename-Step-Up": proof})
		return approval
	}
	t.Fatal("held resolution did not request a second approval")
	return ""
}

func assertHeldRollbackRejectsRevokedSecret(t *testing.T, f *r2Fixture, prod r4REST, path string, rollback r2Config, revision work.ID) {
	t.Helper()
	const secret = "00000000-0000-4000-8000-0000000000fc"
	const version = "00000000-0000-4000-8000-0000000000fd"
	f.sql(`INSERT INTO secret_refs(org_id,id,secret_key,delivery_mode) VALUES($1,$2,'HELD_ROLLBACK_REVOKED','file')`, r2Org, secret)
	f.sql(`INSERT INTO secret_versions(org_id,secret_id,id,version_no,purpose,revoked_at)
VALUES($1,$2,$3,1,'runtime',now())`, r2Org, secret, version)
	f.sql(`INSERT INTO revision_secrets(org_id,project_id,environment_id,application_id,revision_id,service_id,version_id,purpose)
SELECT r.org_id,r.project_id,r.environment_id,r.application_id,r.id,s.id,$3,'runtime'
FROM revisions r JOIN services s ON (r.org_id,r.application_id)=(s.org_id,s.application_id)
WHERE (r.org_id,r.id)=($1,$2) AND s.name='web'`, r2Org, revision.String(), version)
	var denied server.Problem
	prod.call(http.MethodPost, path, rollback, "", 422, &denied)
	if denied.Code != "E-RUN-002" {
		t.Fatalf("revoked rollback secret returned %s", denied.Code)
	}
	f.sql(`DELETE FROM revision_secrets WHERE (org_id,revision_id,version_id)=($1,$2,$3)`, r2Org, revision.String(), version)
}
