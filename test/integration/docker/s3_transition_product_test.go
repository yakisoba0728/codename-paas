//go:build integration

package docker_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestS3ProductDirectDockerRouteBinding(t *testing.T) {
	f, edge, _, first, second := startR4DockerFixture(t, false, true)
	api, intake, artifactKey := f.startR4REST(first, second)
	app := api.declareApplication("s3-direct-route", 0)
	deployment, revision := api.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(deployment.Metadata.Uid.String())
	f.seedR4EdgeRoute(app.Metadata.Uid.String(), r4EdgeRoute, r4EdgeHost)
	const name = "s3-direct-route"
	f.sql("UPDATE routes SET name=$1 WHERE id=$2", name, r4EdgeRoute)
	var group, placement string
	f.query("SELECT selected_group_id::text FROM routes WHERE id=$1", &group, r4EdgeRoute)
	f.query("SELECT id::text FROM placements WHERE application_id=$1", &placement, app.Metadata.Uid.String())
	f.wait("the approved Docker revision has a live signed serving observation", func() bool {
		var found bool
		f.query(`SELECT EXISTS (
SELECT FROM resource_observations report
JOIN agent_progress_checkpoints cp ON (cp.org_id,cp.agent_id,cp.active_session_id)=(report.org_id,report.agent_id,report.report_session_id)
JOIN agent_observation_watermarks wm ON (wm.org_id,wm.agent_id,wm.session_id,wm.heartbeat_sequence) =
    (cp.org_id,cp.agent_id,cp.active_session_id,cp.observation_heartbeat_sequence)
WHERE report.agent_id=$1 AND report.observation ? 'docker_serving_revisions'
  AND wm.resource_id::text=report.observation->>'resource_id' AND cp.observation_lease_until>now())`, &found, r2Agent)
		return found
	})
	request := s3DirectRouteRequest(name, app.Metadata.Uid.String(), group, 1)
	operation := api.apply(api.plan(r4RESTEnv+"/routes/plan", request))
	id := operation.Metadata.Uid.String()
	f.waitR4Rollout(id)
	var raw []byte
	f.query(`SELECT i.canonical_input FROM step_signing_intents i
JOIN signed_envelopes s USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.authorized_action='ApplyRoute'`, &raw, id)
	backends := must(agentwire.DecodeEnvelopeInput(raw)).GetApplyRoute().GetBackends()
	if len(backends) != 1 || backends[0].GetRevisionId() != revision.String() ||
		backends[0].GetPlacementId() != placement || backends[0].GetWorkloadTargetId() != r2Target {
		t.Fatalf("the directly signed route did not bind the deployed Docker backend: %v", backends)
	}
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != http.StatusOK {
		t.Fatalf("the directly signed route was not served by Traefik: status=%d err=%v", status, err)
	}
	f.assertDirectObservationDenied(api, request, edge)

}

func (f *r2Fixture) assertDirectObservationDenied(api r4REST, request r2Config, edge r4Edge) {
	f.t.Helper()
	// Keep the worker projection intact and corrupt only the evidence the signer checks.
	f.sql(`CREATE FUNCTION codename.s3_test_corrupt_backend() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.observation ? 'docker_serving_revisions' THEN
        NEW.report_signature := decode(repeat('ab',64),'hex');
    END IF;
    RETURN NEW;
END $$`)
	f.sql(`CREATE TRIGGER s3_test_corrupt_backend BEFORE INSERT OR UPDATE ON resource_observations
FOR EACH ROW EXECUTE FUNCTION codename.s3_test_corrupt_backend()`)
	f.sql(`UPDATE resource_observations SET report_signature=report_signature WHERE agent_id=$1`, r2Agent)
	request["baseGeneration"] = 2
	operation := api.apply(api.plan(r4RESTEnv+"/routes/plan", request)).Metadata.Uid.String()
	f.wait("the signer denies the forged workload observation", func() bool {
		var refused bool
		f.query(`SELECT EXISTS (SELECT FROM step_signing_intents WHERE operation_id=$1 AND authorized_action='ApplyRoute')
    AND EXISTS (SELECT FROM codename_queue.river_job WHERE args->>'operation_id'=$1::text AND cardinality(errors)>0)`, &refused, operation)
		return refused
	})
	var signed bool
	f.query(`SELECT EXISTS (SELECT FROM signed_envelopes WHERE operation_id=$1)`, &signed, operation)
	if signed {
		f.t.Fatal("a forged backend observation authorized direct route work")
	}
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != http.StatusOK {
		f.t.Fatalf("the rejected route change disturbed serving: status=%d err=%v", status, err)
	}
}

func TestS3ProductDockerTransitionAdoption(t *testing.T) {
	testS3ProductDockerTransitionAdoption(t, false)
}

func TestS3ProductDirectDockerTransitionAdoption(t *testing.T) {
	testS3ProductDockerTransitionAdoption(t, true)
}

func testS3ProductDockerTransitionAdoption(t *testing.T, direct bool) {
	t.Helper()
	f, edge, _, first, second := startR4DockerFixture(t, false, direct)
	fixture, intake, artifactKey := f.startR4REST(first, second)
	app := fixture.declareApplication("s3-adoption", 0)
	appID := app.Metadata.Uid.String()
	appPath := r4RESTEnv + "/applications/" + appID
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	initial, oldRevision := fixture.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	f.assertR4Shift(edge, initial.Metadata.Uid.String(), r4EdgeRoute, r4EdgeHost, 2, 2)

	stage := filepath.Join(f.root, "r4-edge", "stage")
	check(t, os.Rename(stage, stage+"-held"))
	fixture.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	held, nextRevision := fixture.deploy(app, intake, artifactKey, second)
	incident := held.Metadata.Uid.String()
	f.wait("a real edge write with unknown result leaves the rollout held", func() bool {
		var unknown bool
		f.query(`SELECT EXISTS (
SELECT FROM operations o JOIN work_receipts receipt ON (receipt.org_id,receipt.operation_id)=(o.org_id,o.id)
WHERE o.id=$1 AND o.phase='Held' AND o.reason='result-unknown' AND receipt.step_no=2 AND receipt.phase='ResultUnknown')`, &unknown, incident)
		return unknown
	})
	check(t, os.Rename(stage+"-held", stage))

	const replacement = "00000000-0000-4000-8000-000000000082"
	edge.replace(replacement)
	f.waitWithin(60*time.Second, "replacement edge and active workload report the previously served route", func() bool {
		var visible bool
		f.query(`SELECT EXISTS (
SELECT FROM resource_observations WHERE agent_id=$1 AND observation->>'resource_id'=$2
  AND report_counter=0 AND observation ? 'route_transition_evidence')
AND EXISTS (
SELECT FROM resource_observations WHERE agent_id=$3
  AND jsonb_path_exists(observation, '$.docker_serving_revisions[*] ? (@.revision_id == $revision)', jsonb_build_object('revision',$4::text)))
AND (SELECT count(DISTINCT agent_id) FROM agent_progress_checkpoints
  WHERE agent_id IN ($1,$3) AND observation_lease_until>statement_timestamp())=2
AND (SELECT count(DISTINCT agent_id) FROM agent_observation_watermarks
  WHERE agent_id IN ($1,$3))=2
AND NOT EXISTS (SELECT FROM step_signing_intents WHERE operation_id=$5 AND expires_at>statement_timestamp())`,
			&visible, replacement, r4EdgeRoute, r2Agent, oldRevision.String(), incident)
		return visible
	})
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != http.StatusOK {
		t.Fatalf("edge lost the previous serving route after replacement: status=%d err=%v", status, err)
	}

	production := r4REST{f: f, address: "http://" + f.api, bearer: f.seedR4RESTSession(f.identityKey[:], r2ID(r2Installation)),
		client: &http.Client{Timeout: 5 * time.Second}}
	t.Cleanup(production.client.CloseIdleConnections)
	if direct {
		f.assertS3UnadoptedRouteHeld(production, appID, edge)
	}
	key := f.seedS3TOTP()
	defer clear(key)
	production.call(http.MethodGet, "/api/v1/operations/"+incident, nil, "", 200, &held)
	planPath := "/api/v1/operations/" + incident + "/adopt-transition/plan"
	planInput := r2Config{"baseGeneration": held.Metadata.Generation, "resourceRef": r4EdgeRoute, "targetRef": r4EdgeTarget, "reason": "confirm previous serving route after edge replacement"}

	f.sql("UPDATE agent_progress_checkpoints SET docker_serving_capable=false WHERE agent_id=$1", r2Agent)
	var missing server.Problem
	production.call(http.MethodPost, planPath, planInput, "", 422, &missing)
	if missing.Code != "E-RUN-002" {
		t.Fatalf("missing evidence denied with %s", missing.Code)
	}
	f.sql("UPDATE agent_progress_checkpoints SET docker_serving_capable=true WHERE agent_id=$1", r2Agent)
	var signature []byte
	f.query("SELECT report_signature FROM resource_observations WHERE agent_id=$1", &signature, replacement)
	f.sql(`UPDATE resource_observations SET report_signature=decode(repeat('ab',64),'hex') WHERE agent_id=$1`, replacement)
	production.call(http.MethodPost, planPath, planInput, "", 422, &missing)
	if missing.Code != "E-RUN-002" {
		t.Fatalf("altered edge evidence denied with %s", missing.Code)
	}
	f.sql(`UPDATE resource_observations SET report_signature=$2
WHERE agent_id=$1 AND report_signature=decode(repeat('ab',64),'hex')`, replacement, signature)
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != http.StatusOK {
		t.Fatalf("failed evidence changed the serving route: status=%d err=%v", status, err)
	}
	plan := production.plan(planPath, planInput)
	if plan.Status == nil || len(plan.Status.RequiredApprovals) != 1 || plan.Status.RequiredApprovals[0].Kind != "mfa" {
		t.Fatal("the adoption plan did not show its MFA requirement")
	}
	applyPath := s3ApplyPath(plan)
	tag := strconv.Quote(plan.Status.Digest)
	var denied server.Problem
	production.call(http.MethodPost, applyPath, r2Config{}, tag, 403, &denied)
	if denied.Code != "E-AUTH-003" {
		t.Fatalf("missing MFA denied with %s", denied.Code)
	}
	var unapproved bool
	f.query(`SELECT NOT EXISTS (SELECT FROM transition_adoptions WHERE previous_operation_id=$1)
    AND NOT EXISTS (SELECT FROM signed_envelopes signed JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
      WHERE i.agent_id=$2 AND i.authorized_action='ApplyRoute')`, &unapproved, incident, replacement)
	if !unapproved {
		t.Fatal("observation and plan review alone adopted or signed a transition")
	}
	headers := production.s3ApplyHeaders(plan, incident, func() string {
		return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod)
	})
	var accepted, replay server.Operation
	production.callWithHeaders(http.MethodPost, applyPath, r2Config{}, tag, 202, &accepted, headers)
	production.callWithHeaders(http.MethodPost, applyPath, r2Config{}, tag, 202, &replay, headers)
	if accepted.Metadata.Uid != replay.Metadata.Uid {
		t.Fatal("idempotent apply repeated the adoption")
	}
	headers["Idempotency-Key"] = rand.Text()
	production.callWithHeaders(http.MethodPost, applyPath, r2Config{}, tag, 409, &denied, headers)
	if denied.Code != "E-PLAN-005" {
		t.Fatalf("reapplied plan denied with %s", denied.Code)
	}

	var routeDigest []byte
	f.query(`SELECT (a.evidence->'RouteDigest')::text
FROM transition_adoptions a
JOIN operations old ON (old.org_id,old.id)=(a.org_id,a.previous_operation_id)
JOIN mfa_consumptions m ON (m.challenge_id,m.session_id)=(a.mfa_challenge_id,a.approver_session_id)
JOIN transition_adoption_verifications v ON (v.org_id,v.plan_id,v.plan_digest,v.evidence_digest)=(a.org_id,a.plan_id,a.plan_digest,a.evidence_digest)
WHERE old.phase='Held' AND a.previous_operation_id=$1 AND a.adoption_operation_id=$2`, &routeDigest, incident, accepted.Metadata.Uid.String())

	if direct {
		f.assertS3ProfileChangeHeld(production, appID, edge, "")
	}
	next := f.s3EdgeSuccessor(production, app, nextRevision, direct)
	nextID := next.Metadata.Uid.String()
	f.waitR4Rollout(nextID)
	var count int
	f.query(`SELECT count(*) FROM signed_envelopes signed JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
JOIN transition_adoption_uses used USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.role='edge' AND i.authorized_action='ApplyRoute' AND used.adoption_operation_id=$2`,
		&count, nextID, accepted.Metadata.Uid.String())
	var raw []byte
	f.query("SELECT canonical_input FROM step_signing_intents WHERE operation_id=$1 AND authorized_action='ApplyRoute'", &raw, nextID)
	route := must(agentwire.DecodeEnvelopeInput(raw)).GetApplyRoute()
	var want work.Digest
	check(t, json.Unmarshal(routeDigest, &want))
	if count != 1 || len(route.GetExpectedRouteTransitionDigest()) != len(want) ||
		subtle.ConstantTimeCompare(route.ExpectedRouteTransitionDigest, want[:]) != 1 {
		t.Fatal("the next signed edge work did not carry the adopted baseline")
	}
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != http.StatusOK {
		t.Fatalf("the signed successor failed to serve through Traefik: status=%d err=%v", status, err)
	}
	if direct {
		f.assertS3ProfileChangeHeld(production, appID, edge, nextID)
		f.assertS3ProfileChangeAfterAdoption(production, appID, nextID, accepted.Metadata.Uid.String())
	} else {
		f.assertS3RolloutWaitsForRouteSigner(production, appPath, nextID, oldRevision)
	}
}

func (f *r2Fixture) s3EdgeSuccessor(api r4REST, app server.Application, revision work.ID, direct bool) server.Operation {
	f.t.Helper()
	appID := app.Metadata.Uid.String()
	if !direct {
		appPath := r4RESTEnv + "/applications/" + appID
		api.call(http.MethodGet, appPath, nil, "", 200, &app)
		return api.apply(api.plan(appPath+"/releases/plan", r2Config{
			"baseGeneration": app.Metadata.Generation, "revisionRef": revision.String(),
		}))
	}
	const name = "s3-adoption"
	f.sql("UPDATE routes SET name=$1 WHERE id=$2", name, r4EdgeRoute)
	var generation uint64
	var group string
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT route_generation::bigint,selected_group_id::text FROM routes WHERE id=$1`, r4EdgeRoute).
		Scan(&generation, &group))
	return api.apply(api.plan(r4RESTEnv+"/routes/plan", s3DirectRouteRequest(name, appID, group, generation)))
}

func s3DirectRouteRequest(name, app, group string, generation uint64) r2Config {
	return r2Config{"name": name, "baseGeneration": generation, "spec": r2Config{
		"host": r4EdgeHost, "applicationRef": app, "service": "web", "port": "http",
		"exposure": r2Config{"mode": "edge"}, "dns": r2Config{"mode": "manual"},
		"routing": r2Config{"mode": "single", "groupRefs": []string{group}},
	}}
}

func (f *r2Fixture) seedS3TOTP() []byte {
	f.t.Helper()
	installation, user := r2ID(r2Installation), r2ID("00000000-0000-4000-8000-0000000000a1")
	key := r4IdentityDigest(f.identityKey[:], "codename/identity/seal/v1", installation[:])
	defer clear(key)
	aead := must(cipher.NewGCM(must(aes.NewCipher(key))))
	nonce, secret := make([]byte, aead.NonceSize()), make([]byte, 20)
	rand.Read(nonce)
	rand.Read(secret)
	f.sql("UPDATE users SET mfa_ciphertext=$1,last_totp_step=1 WHERE id=$2",
		aead.Seal(nonce, nonce, secret, append(installation[:], user[:]...)), user)
	return secret
}
