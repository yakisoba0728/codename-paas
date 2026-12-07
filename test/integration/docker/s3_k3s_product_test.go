//go:build integration

package docker_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
)

func TestS3ProductKubernetesTransitionAdoption(t *testing.T) {
	namespace, gatewayNamespace := os.Getenv("R3B_NAMESPACE"), os.Getenv("R3B_GATEWAY_NAMESPACE")
	if os.Getenv("CODENAME_TEST_K3S_PRODUCT") != "1" || namespace == "" || gatewayNamespace == "" {
		t.Skip("CODENAME_TEST_K3S_PRODUCT=1 test/integration/kubernetes/run.sh isolated gateway")
	}
	f := r2Setup(t, t.Context(), buildR2(t), work.Digest(must(hex.DecodeString(k3sImage))))
	f.directRoutes, f.routeCompletion = true, true
	f.startConnectorEnrollmentRoles()
	human := f.restApprover(8)
	cluster, target := human.connectCluster(namespace, gatewayNamespace)
	f.attestEncryption(target, namespace)
	node, agent, enrollment := human.requestConnector(cluster, target, "s3-before")
	human.decideConnector(agent, enrollment, http.StatusOK, "")
	if code := enrollment.exit(); code != 0 {
		t.Fatalf("connector enrollment returned %d: %s", code, enrollment.output())
	}
	stop := f.serveEnrolledConnector(node, target, namespace, gatewayNamespace)
	// The connector proves NetworkPolicy enforcement before signing its first observation.
	human.waitClusterVerifiedWithin(cluster, 90*time.Second)
	lab, first := f.deployUsingEnrolledConnector(t, namespace, gatewayNamespace, target, agent)
	api := r4REST{f: f, address: "http://" + f.api, bearer: human.sessions[0], client: human.client}
	route := lab.planK3sProductRoute(api, target, agent, first.revision)
	lab.deleteK3sProductRoute(api, route, routeGeneration(api, route))
	// The rollouts below confirm their SHIFT with EndpointSlices only: an owned
	// route would need the public probe the lab lacks.
	lab.publishS3FixtureRoute()

	held := k3sRelease{plan: "00000000-0000-4000-8000-0000000001f0", operation: "00000000-0000-4000-8000-0000000001f1",
		revision: "00000000-0000-4000-8000-0000000001f2", outbox: "00000000-0000-4000-8000-0000000001f3", generation: 2}
	lab.seedRelease(held)
	lab.interruptS3Shift(held)
	stop()
	f.sql("UPDATE agents SET revoked_at=now() WHERE id=$1", agent)
	replacement, replacementID, run := human.requestConnector(cluster, target, "s3-after")
	human.decideConnector(replacementID, run, http.StatusOK, "")
	if code := run.exit(); code != 0 {
		t.Fatalf("replacement connector enrollment returned %d: %s", code, run.output())
	}
	f.serveEnrolledConnector(replacement, target, namespace, gatewayNamespace)
	// The adoption plan and its apply each run the signer's transition review.
	// Wait for what that review accepts, and report it if the apply fails.
	defer func() {
		if t.Failed() {
			_, state := lab.s3ReviewState(replacementID, first.revision)
			t.Logf("transition review input at failure: %s", state)
		}
	}()
	lab.wait("the new connector's latest heartbeat covers its signed stable Service report and the previous write permit has expired", 90*time.Second, func() bool {
		var expired bool
		lab.query(`SELECT NOT EXISTS (SELECT FROM step_signing_intents WHERE operation_id=$1 AND expires_at>statement_timestamp())`,
			&expired, held.operation)
		ready, _ := lab.s3ReviewState(replacementID, first.revision)
		return expired && ready
	})
	lab.assertS3GatewayRevision(first.revision)

	adoption := api.planS3Adoption(held.operation, k3sService, target.String())
	apply := api.s3ApplyHeaders(adoption, held.operation, human.code)
	var applied server.Operation
	api.callWithHeaders(http.MethodPost, s3ApplyPath(adoption), r2Config{}, strconv.Quote(adoption.Status.Digest), 202, &applied, apply)
	for _, choice := range []string{"retry", "skip", "rollback"} {
		checkHeldChoice(api, held.operation, choice, 409, "E-RES-002")
	}
	lab.assertS3ConnectorSuccessor(api, held, first, applied, replacementID)
	// Last: the narrowed listener leaves the connector's periodic evidence
	// degraded until its next recheck. A signed removal still deletes the
	// route the narrowed listener refused.
	outside := lab.assertK3sOutsideListener(api)
	lab.deleteK3sProductRoute(api, outside, routeGeneration(api, outside))
}

func TestProductKubernetesHeldAuthorityResolutionMatrix(t *testing.T) {
	for _, test := range []struct{ reason, resolution string }{
		{"ai-disabled", "retry"}, {"principal-revoked", "retry"}, {"principal-revoked", "skip"}, {"policy-changed", "skip"},
	} {
		t.Run(test.reason+"-"+test.resolution, func(t *testing.T) {
			lab, human, initial := startHeldKubernetesFixture(t)
			lab.checkHeldAuthorityResolution(lab.heldMatrixProductSession(), human, test.reason, test.resolution, initial.revision)
		})
	}
}

func TestProductKubernetesHeldUnknownRetryPreservesEffect(t *testing.T) {
	lab, _, _ := startHeldKubernetesFixture(t)
	lab.checkHeldUnknownRetry(lab.heldMatrixProductSession())
}

func startHeldKubernetesFixture(t *testing.T) (*k3sLab, *r2RESTApprover, k3sRelease) {
	t.Helper()
	namespace, gatewayNamespace := os.Getenv("R3B_NAMESPACE"), os.Getenv("R3B_GATEWAY_NAMESPACE")
	if os.Getenv("CODENAME_TEST_K3S_PRODUCT") != "1" || namespace == "" || gatewayNamespace == "" {
		t.Skip("CODENAME_TEST_K3S_PRODUCT=1 test/integration/kubernetes/run.sh isolated gateway")
	}
	root := buildR2(t)
	_, dsn := testkit.PostgresWithTimeout(t, 10*time.Minute)
	f := r2SetupDatabase(t, t.Context(), root, work.Digest(must(hex.DecodeString(k3sImage))), dsn, 13*time.Hour)
	f.startConnectorEnrollmentRoles()
	human := f.restApprover(8)
	cluster, target := human.connectCluster(namespace, gatewayNamespace)
	f.attestEncryption(target, namespace)
	node, agent, enrollment := human.requestConnector(cluster, target, "held-matrix")
	human.decideConnector(agent, enrollment, http.StatusOK, "")
	if code := enrollment.exit(); code != 0 {
		t.Fatalf("connector enrollment returned %d: %s", code, enrollment.output())
	}
	f.serveEnrolledConnector(node, target, namespace, gatewayNamespace)
	human.waitClusterVerifiedWithin(cluster, 90*time.Second)
	lab, initial := f.deployUsingEnrolledConnector(t, namespace, gatewayNamespace, target, agent)
	return lab, human, initial
}

func (lab *k3sLab) nextHeldRelease(api r4REST) (string, server.Application, k3sRelease) {
	lab.t.Helper()
	path := r4RESTEnv + "/applications/" + k3sApp
	var app server.Application
	api.call(http.MethodGet, path, nil, "", 200, &app)
	ids := id.Random{}
	held := k3sRelease{plan: must(ids.New()).String(), operation: must(ids.New()).String(), revision: must(ids.New()).String(),
		outbox: must(ids.New()).String(), generation: int(app.Metadata.Generation) + 1}
	lab.seedRelease(held)
	return path, app, held
}

func (lab *k3sLab) checkHeldUnknownRetry(api r4REST) {
	lab.t.Helper()
	_, _, held := lab.nextHeldRelease(api)
	lab.interruptS3Shift(held)
	checkHeldChoice(api, held.operation, "skip", 422, "E-REQ-006")
	checkHeldChoice(api, held.operation, "rollback", 422, "E-REQ-006")
	lab.wait("the connector's original signed intent becomes quiescent", 100*time.Second, func() bool {
		var expired bool
		lab.query(`SELECT expires_at+interval '35 seconds'<=now() FROM step_signing_intents
WHERE operation_id=$1 AND step_no=2 AND attempt=1`, &expired, held.operation)
		return expired
	})
	plan := checkHeldChoice(api, held.operation, "retry", 201, "")
	child := applyAuthorityResolution(lab.t, api, plan, held.operation, "")
	lab.waitSucceeded(k3sRelease{operation: child})
	lab.waitSucceeded(held)
	lab.assertServing(held.revision)
	var sameEffect bool
	lab.query(`SELECT count(*)=2 AND count(DISTINCT i.attempt)=2 AND count(DISTINCT i.work_digest)=1
    AND count(DISTINCT i.resource_fence)=1 AND count(DISTINCT i.resource_generation)=1
FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.step_no=2`, &sameEffect, held.operation)
	if !sameEffect {
		lab.t.Fatal("the recovered connector Shift changed the step's digest or resource fence")
	}
}

func (lab *k3sLab) checkHeldAuthorityResolution(api r4REST, approver *r2RESTApprover, reason, resolution, healthy string) {
	lab.t.Helper()
	f := lab.r2Fixture
	path, app, held := lab.nextHeldRelease(api)
	restore := f.changeHeldAuthority(held.operation, reason)
	f.publishOperationStep(held.operation, held.outbox, 0)
	lab.wait("the connector rollout is held before the next effect", 30*time.Second, func() bool {
		var matched bool
		f.query(`SELECT phase='Held' AND reason=$2 FROM operations WHERE id=$1`, &matched, held.operation, reason)
		return matched
	})
	checkHeldChoice(api, held.operation, "retry", 422, "E-REQ-006")
	skip := checkHeldChoice(api, held.operation, "skip", 201, "")
	checkHeldChoice(api, held.operation, "rollback", 201, "")
	if resolution == "skip" {
		approval := approveHeldStop(lab.t, approver, skip, app)
		f.blockHeldStopProjection()
		child := applyAuthorityResolution(lab.t, api, skip, held.operation, approval)
		checkHeldChoice(api, held.operation, "skip", 409, "E-PLAN-005")
		assertHeldMatrixAppBlocked(lab.t, api, &app, r2ID(healthy))
		f.sql(`DROP TRIGGER held_fixture_block_stop_projection ON operations`)
		lab.waitSucceeded(k3sRelease{operation: child})
	} else {
		restore()
		assertStillHeld(lab.t, f, held.operation)
		child := applyAuthorityResolution(lab.t, api, checkHeldChoice(api, held.operation, "retry", 201, ""), held.operation, "")
		lab.waitSucceeded(k3sRelease{operation: child})
		lab.waitSucceeded(held)
		lab.assertServing(held.revision)
		healthy = held.revision
	}
	api.call(http.MethodGet, path, nil, "", 200, &app)
	next := api.apply(api.plan(path+"/releases/plan", r2Config{"baseGeneration": app.Metadata.Generation, "revisionRef": healthy}))
	if reason != "policy-changed" {
		lab.waitSucceeded(k3sRelease{operation: next.Metadata.Uid.String()})
	}
}

func (lab *k3sLab) interruptS3Shift(held k3sRelease) {
	lab.t.Helper()
	// Fail the Service update path after the agent accepts the signed shift.
	// The stable selector and endpoints remain on the first revision.
	services := lab.admin.CoreV1().Services(lab.namespace)
	name := "cn-" + k3sService
	_, err := services.Patch(lab.ctx, name, types.MergePatchType,
		[]byte(`{"metadata":{"annotations":{"codename.example/service-port-history":"{"}}}`), meta.PatchOptions{})
	check(lab.t, err)
	lab.publishOperationStep(held.operation, held.outbox, 0)
	lab.wait("the signed connector shift has an unknown result", 90*time.Second, func() bool {
		var recorded bool
		lab.query(`SELECT EXISTS (SELECT FROM operations o JOIN work_receipts r ON (r.org_id,r.operation_id)=(o.org_id,o.id)
WHERE o.id=$1 AND o.phase='Held' AND o.reason='result-unknown' AND r.step_no=2 AND r.phase='ResultUnknown')`, &recorded, held.operation)
		return recorded
	})
	_, err = services.Patch(lab.ctx, name, types.MergePatchType,
		[]byte(`{"metadata":{"annotations":{"codename.example/service-port-history":null}}}`), meta.PatchOptions{})
	check(lab.t, err)
}

const s3GatewayHostname = "route.r3b.test"

func (lab *k3sLab) publishS3FixtureRoute() {
	lab.t.Helper()
	cfg, _, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(lab.t, err)
	client := must(gatewayclient.NewForConfig(cfg))
	_, err = client.GatewayV1().HTTPRoutes(lab.namespace).Create(lab.ctx, &gateway.HTTPRoute{
		ObjectMeta: meta.ObjectMeta{Name: "s3-stable-service"},
		Spec: gateway.HTTPRouteSpec{
			CommonRouteSpec: gateway.CommonRouteSpec{ParentRefs: []gateway.ParentReference{{
				Name: "r3b-gateway", Namespace: new(gateway.Namespace(lab.gateway)), SectionName: new(gateway.SectionName("websecure")),
			}}},
			Hostnames: []gateway.Hostname{s3GatewayHostname},
			Rules: []gateway.HTTPRouteRule{{BackendRefs: []gateway.HTTPBackendRef{{
				BackendRef: gateway.BackendRef{BackendObjectReference: gateway.BackendObjectReference{
					Name: gateway.ObjectName("cn-" + k3sService), Port: new(gateway.PortNumber(80)),
				}},
			}}}},
		},
	}, meta.CreateOptions{})
	check(lab.t, err)
}

func (lab *k3sLab) assertS3GatewayRevision(revision string) {
	lab.t.Helper()
	lab.assertServing(revision)
	pods := must(lab.admin.CoreV1().Pods(lab.namespace).List(lab.ctx, meta.ListOptions{LabelSelector: k3sRevision + "=" + revision}))
	if len(pods.Items) != 1 {
		lab.t.Fatalf("expected one serving Pod of revision %s, got %d", revision, len(pods.Items))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(os.Getenv("R3B_CA"))) {
		lab.t.Fatal("the disposable Gateway CA is missing")
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{ServerName: s3GatewayHostname, RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	defer client.CloseIdleConnections()
	var status int
	var last error
	if err := wait.PollUntilContextTimeout(lab.ctx, 250*time.Millisecond, 25*time.Second, true, func(ctx context.Context) (bool, error) {
		req := must(http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:"+os.Getenv("R3B_PORT")+"/", nil))
		req.Host = s3GatewayHostname
		response, err := client.Do(req)
		last = err
		if err != nil {
			return false, nil
		}
		defer response.Body.Close()
		status = response.StatusCode
		body, err := io.ReadAll(io.LimitReader(response.Body, 8192))
		return status == 200 && strings.Contains(string(body), "Hostname: "+pods.Items[0].Name+"\n"), err
	}); err != nil {
		lab.t.Fatalf("Traefik did not serve Pod %s: status=%d request=%v wait=%v", pods.Items[0].Name, status, last, err)
	}
}

func (lab *k3sLab) assertS3ConnectorSuccessor(api r4REST, held, first k3sRelease, applied server.Operation, agent work.ID) {
	lab.t.Helper()
	var fence uint64
	lab.query(`SELECT a.previous_fence FROM transition_adoptions a
JOIN operations old ON (old.org_id,old.id)=(a.org_id,a.previous_operation_id)
JOIN mfa_consumptions m ON (m.challenge_id,m.session_id)=(a.mfa_challenge_id,a.approver_session_id)
JOIN transition_adoption_verifications v ON (v.org_id,v.plan_id,v.plan_digest,v.evidence_digest)=(a.org_id,a.plan_id,a.plan_digest,a.evidence_digest)
WHERE old.phase='Held' AND a.previous_operation_id=$1 AND a.adoption_operation_id=$2 AND a.evidence->>'Revision'=$3`,
		&fence, held.operation, applied.Metadata.Uid.String(), first.revision)
	history := lab.r2Fixture.s3TakeoverHistory(held.operation)
	path := r4RESTEnv + "/applications/" + k3sApp
	var app server.Application
	api.call(http.MethodGet, path, nil, "", 200, &app)
	next := api.apply(api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "revisionRef": held.revision,
	}))
	operation := next.Metadata.Uid.String()
	lab.waitSucceeded(k3sRelease{operation: operation})
	lab.r2Fixture.assertS3Takeover(held.operation, operation, applied.Metadata.Uid.String(), history)
	var raw []byte
	var nextFence uint64
	var signed int
	check(lab.t, lab.r2Fixture.admin.QueryRow(lab.ctx, `SELECT i.canonical_input,i.resource_fence,count(*) OVER ()
FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
JOIN transition_adoption_uses used USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.step_no=2 AND i.agent_id=$2 AND used.adoption_operation_id=$3`, operation, agent, applied.Metadata.Uid.String()).Scan(&raw, &nextFence, &signed))
	intent := must(agentwire.ReadConnectorRevision(raw))
	if signed != 1 || intent.Expected.String() != first.revision || intent.Revision.String() != held.revision || nextFence <= fence {
		lab.t.Fatal("the first signed connector shift did not use the adopted selector and higher fence")
	}
	lab.assertS3GatewayRevision(held.revision)
}

// s3ReviewState reads what the signer's transition review reads for the
// connector's Service: the watermark in the current heartbeat and the one
// stored signed report. The review needs that report to be at or above the
// watermark, to carry the checkpoint's journal counter and to be serving.
// The connector can advance the watermark before the worker stores the
// report it covers, so the stored row alone does not show readiness.
func (lab *k3sLab) s3ReviewState(agent work.ID, revision string) (bool, string) {
	lab.t.Helper()
	var signing, signature []byte
	var floor, counter int64
	var leased, current bool
	err := lab.r2Fixture.admin.QueryRow(lab.ctx, `
SELECT coalesce(obs.report_signing_bytes,''::bytea),coalesce(obs.report_signature,''::bytea),wm.observation_sequence,c.counter::bigint,
    c.observation_lease_until>statement_timestamp(),obs.report_session_id IS NOT DISTINCT FROM c.active_session_id
FROM agent_progress_checkpoints c
JOIN agent_observation_watermarks wm ON (wm.org_id,wm.agent_id,wm.session_id,wm.heartbeat_sequence)
    =(c.org_id,c.agent_id,c.active_session_id,c.observation_heartbeat_sequence) AND wm.resource_id=$2::uuid
LEFT JOIN resource_observations obs ON (obs.org_id,obs.agent_id)=(c.org_id,c.agent_id)
    AND obs.observation->>'resource_id'=$2::uuid::text
WHERE c.agent_id=$1`, agent, k3sService).Scan(&signing, &signature, &floor, &counter, &leased, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "the current heartbeat has no watermark for the Service"
	}
	check(lab.t, err)
	if len(signing) == 0 {
		return false, fmt.Sprintf("no stored report, watermark=%d", floor)
	}
	report, err := agentwire.DecodeCommittedObservation(signing, signature)
	if err != nil {
		return false, fmt.Sprintf("stored report does not decode: %v", err)
	}
	seen, err := agentwire.ParseResourceObservation(report, time.Now())
	if err != nil {
		return false, fmt.Sprintf("stored report is not current: %v", err)
	}
	serving := agentwire.IsServingResourceObservation(report)
	state := fmt.Sprintf("lease=%t current-session=%t watermark=%d report=%d journal=%d/%d revision=%s serving=%t age=%s",
		leased, current, floor, seen.Sequence, seen.Counter, counter, seen.Revision, serving, time.Since(seen.ObservedAt).Round(time.Millisecond))
	return leased && current && floor > 0 && seen.Sequence >= uint64(floor) && seen.Counter == uint64(counter) &&
		seen.Revision.String() == revision && serving, state
}

func (api r4REST) planS3Adoption(incident, resource, target string) server.ChangePlan {
	api.f.t.Helper()
	path := "/api/v1/operations/" + incident
	var held server.Operation
	api.call(http.MethodGet, path, nil, "", 200, &held)
	return api.plan(path+"/adopt-transition/plan", r2Config{
		"baseGeneration": held.Metadata.Generation, "resourceRef": resource, "targetRef": target,
		"reason": "confirm the serving state after the identity replacement",
	})
}

func s3ApplyPath(plan server.ChangePlan) string {
	return "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
}

func (api r4REST) s3ApplyHeaders(plan server.ChangePlan, incident string, code func() string) map[string]string {
	api.f.t.Helper()
	return api.heldApplyHeaders(plan, incident, "", code)
}

func (api r4REST) heldApplyHeaders(plan server.ChangePlan, incident, approval string, code func() string) map[string]string {
	api.f.t.Helper()
	intent := must(requestproof.ApplyDigest(plan.Status.Digest, approval))
	var challenge server.StepUpChallenge
	api.call(http.MethodPost, "/api/v1/auth/step-up/challenge", r2Config{
		"operation": "applyChangePlan", "orgRef": r2Org, "projectRef": "00000000-0000-4000-8000-0000000000a2",
		"environmentRef": "00000000-0000-4000-8000-0000000000a3", "targetRef": incident, "requestDigest": "sha256:" + intent.String(),
	}, "", 200, &challenge)
	var proof server.StepUpProofIssued
	api.call(http.MethodPost, "/api/v1/auth/step-up/verify", r2Config{
		"challengeId": challenge.ChallengeId, "totp": code(),
	}, "", 200, &proof)
	return map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": proof.Proof}
}
