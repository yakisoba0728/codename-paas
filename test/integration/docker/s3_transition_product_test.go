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

func TestS3ProductDockerTransitionAdoption(t *testing.T) {
	f, edge, _, first, second := startR4DockerRollout(t, false)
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

	production.call(http.MethodGet, appPath, nil, "", 200, &app)
	next := production.apply(production.plan(appPath+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "revisionRef": nextRevision.String(),
	}))
	nextID := next.Metadata.Uid.String()
	f.waitR4Rollout(nextID)
	var count int
	f.query(`SELECT count(*) FROM signed_envelopes signed JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.role='edge' AND i.authorized_action='ApplyRoute'`, &count, nextID)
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
