//go:build integration

package docker_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestProductDockerHeldRetrySignsAfterEarlierRejection(t *testing.T) {
	f, _, operation, _ := startUnknownEdgeResult(t, false)
	f.seedHeldAttemptHistory(operation)
	f.waitHeldShiftQuiescent(operation)
	api := f.heldProductREST()
	checkHeldChoice(api, operation, "skip", 422, "E-REQ-006")
	checkHeldChoice(api, operation, "rollback", 422, "E-REQ-006")
	f.checkHeldAttemptProvedUnaccepted(api, operation)
	plan := checkHeldChoice(api, operation, "retry", 201, "")
	key := f.seedS3TOTP()
	defer clear(key)
	headers := api.s3ApplyHeaders(plan, operation, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	var resolution server.Operation
	api.callWithHeaders(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 202, &resolution, headers)
	f.waitWithin(35*time.Second, "the product signer authorizes attempt 3 with the latest intent's binding", func() bool {
		var signed bool
		f.query(`SELECT EXISTS (
  SELECT FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
  JOIN step_signing_intents prev ON (prev.org_id,prev.operation_id,prev.step_no)=(i.org_id,i.operation_id,i.step_no)
  WHERE i.operation_id=$1 AND i.step_no=2 AND i.attempt=3 AND prev.attempt=2
    AND i.lease_fence=prev.lease_fence+1 AND i.work_digest=prev.work_digest
    AND (i.resource_generation,i.resource_fence)=(prev.resource_generation,prev.resource_fence)
)`, &signed, operation)
		return signed
	})
}

func (f *r2Fixture) checkHeldAttemptProvedUnaccepted(api r4REST, operation string) {
	f.t.Helper()
	f.sql(`UPDATE agent_progress_checkpoints c
SET journal_proven_counter=c.counter,journal_proven_at=i.expires_at+interval '6 seconds'
FROM step_signing_intents i
WHERE (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)=(i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)
 AND i.operation_id=$1 AND i.step_no=2 AND i.attempt=2`, operation)
	f.sql(`CREATE TEMP TABLE held_latest_report_fixture AS SELECT * FROM work_receipts
WHERE operation_id=$1 AND step_no=2 AND attempt=2 AND phase='Accepted'`, operation)
	f.sql(`DELETE FROM work_receipts WHERE operation_id=$1 AND step_no=2 AND attempt=2 AND phase='Accepted'`, operation)
	for _, choice := range []string{"retry", "skip", "rollback"} {
		checkHeldChoice(api, operation, choice, 201, "")
	}
	f.sql(`INSERT INTO work_receipts SELECT * FROM held_latest_report_fixture`)
}

func (f *r2Fixture) seedHeldAttemptHistory(operation string) {
	f.t.Helper()
	// Seed a previous execution history in the isolated control plane. Sign the
	// latest fixture intent with the fixture key so the product signer must still
	// reconstruct and verify it before issuing the successor.
	var issued, expires time.Time
	var generation, resourceFence, leaseFence int64
	var raw []byte
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT issued_at,expires_at,resource_generation::bigint,
resource_fence::bigint,lease_fence::bigint,canonical_input FROM step_signing_intents
WHERE operation_id=$1 AND step_no=2 AND attempt=1`, operation).
		Scan(&issued, &expires, &generation, &resourceFence, &leaseFence, &raw))
	input := must(agentwire.DecodeSignerInput(raw))
	envelope := must(agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
		ProjectID: r2ID("00000000-0000-4000-8000-0000000000a2"), EnvironmentID: r2ID("00000000-0000-4000-8000-0000000000a3"),
		ResourceID: r2ID(r4EdgeRoute), Role: work.RoleEdge, Scope: work.ScopeEnvironment, IssuedAt: issued, Input: input,
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{
				OperationID: r2ID(operation), AgentID: r2ID(r4EdgeAgent), TargetID: r2ID(r4EdgeTarget), Step: 2, Sequence: 2, Attempt: 2,
				TrustGeneration: 1, EnrollmentGeneration: 2, ResourceGeneration: work.Generation(generation),
				ResourceFence: work.ResourceFence(resourceFence), LeaseFence: work.ResourceFence(leaseFence + 1),
			},
			InputDigest: input.Digest, PolicyGeneration: 1, KeyID: "work-test", ExpiresAt: expires,
		},
	}))
	var nonce [32]byte
	rand.Read(nonce[:])
	private := ed25519.NewKeyFromSeed(f.signSeed[:])
	defer clear(private)
	signature := ed25519.Sign(private, must(envelope.SigningInput(nonce)))
	f.sql(`INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,
 resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
 policy_generation,enrollment_generation,trust_generation,lease_fence)
SELECT org_id,operation_id,step_no,2,2,target_id,agent_id,role,resource_id,resource_generation,resource_fence,
 work_digest,$2,authorized_action,canonical_input,issued_at,expires_at,policy_generation,enrollment_generation,trust_generation,lease_fence+1
FROM step_signing_intents WHERE operation_id=$1 AND step_no=2 AND attempt=1`, operation, nonce[:])
	f.sql(`INSERT INTO signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature,signed_at)
SELECT org_id,operation_id,step_no,2,key_id,$2,signed_at FROM signed_envelopes
WHERE operation_id=$1 AND step_no=2 AND sequence_no=1`, operation, signature)
	f.sql(`UPDATE work_receipts SET sequence_no=2,attempt=2 WHERE operation_id=$1 AND step_no=2 AND phase='Accepted'`, operation)
	f.sql(`UPDATE operation_steps SET attempt=2,lease_fence=lease_fence+1 WHERE operation_id=$1 AND step_no=2`, operation)
	f.sql(`UPDATE work_receipts SET phase='Rejected',result_code='E-RUN-002' WHERE operation_id=$1 AND step_no=2 AND phase='ResultUnknown'`, operation)
}
