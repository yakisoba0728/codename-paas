//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

func r2RecoveryFixture(t *testing.T) *r2Fixture {
	t.Helper()
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	f := r2Setup(t, t.Context(), buildR2(t), work.Digest(sha256.Sum256([]byte("fixture-image"))))
	f.startRoles()
	return f
}

func TestR2WorkerRecoversAfterPostgresOutage(t *testing.T) {
	f := r2RecoveryFixture(t)
	worker := f.roles["worker"]
	started := f.docker("inspect", "-f", "{{.State.StartedAt}}", worker)
	check(t, f.admin.Close(f.ctx))
	check(t, f.database.InterruptPrimary(f.ctx, 35*time.Second))
	f.admin = must(pgx.Connect(f.ctx, f.adminDSN))
	f.sql("SET search_path=codename,pg_catalog")
	f.publish()
	f.wait("worker publishes work after PostgreSQL recovers", func() bool {
		var signed int
		f.query("SELECT count(*) FROM signed_envelopes", &signed)
		return signed == 1
	})
	if f.docker("inspect", "-f", "{{.State.StartedAt}}", worker) != started {
		t.Fatal("worker restarted during the outage")
	}
}

func TestR2ProductRetriesExpiredUnsignedStep(t *testing.T) {
	f := r2RecoveryFixture(t)
	const membership = " WHERE org_id='" + r2Org + "' AND user_id='00000000-0000-4000-8000-0000000000a1'"
	f.sql("UPDATE memberships SET revoked_at=now()" + membership)
	f.publish()
	f.wait("unsigned lease prepared", func() bool {
		var count int
		f.query("SELECT count(*) FROM step_signing_intents", &count)
		return count == 1
	})
	timer := time.NewTimer(35 * time.Second)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	case <-timer.C:
	}
	f.sql("UPDATE memberships SET revoked_at=NULL" + membership)
	f.wait("signer signature and worker proposal", func() bool {
		var count int
		f.query("SELECT count(*) FROM signed_envelopes WHERE sequence_no=2 AND step_no=0", &count)
		return count == 1
	})
	var count int
	f.query("SELECT count(*) FROM signed_envelopes", &count)
	if count != 1 {
		t.Fatalf("expected one envelope, got %d", count)
	}
}

func TestR2ProductIssuesStageOne(t *testing.T) {
	f := r2RecoveryFixture(t)
	f.sql(`
INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
SELECT org_id,project_id,environment_id,application_id,'00000000-0000-4000-8000-0000000000e0',service_id,group_id,'first-stage',1
FROM placements WHERE id='00000000-0000-4000-8000-0000000000e4';
UPDATE change_plans SET typed_input=jsonb_set(typed_input,'{placementRefs}',
    jsonb_build_array('00000000-0000-4000-8000-0000000000e0',typed_input->'placementRefs'->0))`)
	f.publishStep(1)
	f.wait("signer signature and worker proposal", func() bool {
		var count int
		f.query("SELECT count(*) FROM signed_envelopes WHERE step_no=1 AND sequence_no=1", &count)
		return count == 1
	})
}

func TestR2LockedSessionReportsWithoutLeaseRenewal(t *testing.T) {
	f := r2RecoveryFixture(t)
	f.publish()
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	wire, cp, head := f.authenticatedStream(ctx)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	digest := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	proof := func(sequence, counter uint64) *agentwire.ReportProof {
		return &agentwire.ReportProof{AgentId: r2Agent, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
			KeyId: hex.EncodeToString(digest[:]), ReportSequence: sequence, JournalCounter: counter}
	}
	heartbeat := func(sequence uint64) {
		h := &agentwire.Heartbeat{SessionId: cp.SessionId, Sequence: sequence, TrustGeneration: 1, EnrollmentGeneration: 2,
			SentAt: agentwire.Timestamp(time.Now()), Writable: true, ReportProof: proof(sequence, head.Counter)}
		h.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(h)))
		check(t, wire.Send(h))
	}
	heartbeat(1)
	_, err := receiveAgent[*agentwire.SessionLease](wire)
	check(t, err)
	envelope, err := receiveAgent[*agentwire.SignedEnvelope](wire)
	check(t, err)
	f.sql("UPDATE installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed'")
	heartbeat(2)
	problem, err := receiveAgent[*agentwire.ProtocolProblem](wire)
	check(t, err)
	if problem.Code != "observe-only" {
		t.Fatalf("unexpected lease denial: %v", problem)
	}
	receipt := &agentwire.Receipt{OperationId: envelope.OperationId, AgentId: r2Agent, TargetId: r2Target,
		Step: envelope.Step, Sequence: envelope.Sequence, Attempt: envelope.Attempt, WorkDigest: envelope.WorkDigest,
		TrustGeneration: 1, EnrollmentGeneration: 2, LeaseFence: envelope.LeaseFence,
		ResourceGeneration: envelope.ResourceGeneration, ResourceFence: envelope.ResourceFence,
		ReceiptPhase: agentwire.Accepted, ReportProof: proof(head.Counter+1, head.Counter+1)}
	receipt.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(receipt)))
	check(t, wire.Send(receipt))
	_, err = receiveAgent[*agentwire.ReceiptAck](wire)
	check(t, err)
	receipt.ReceiptPhase = agentwire.Completed
	receipt.ObservedGeneration = envelope.ResourceGeneration
	receipt.ResourceIds = []string{envelope.ResourceId}
	receipt.ReportProof = proof(head.Counter+2, head.Counter+2)
	receipt.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(receipt)))
	check(t, wire.Send(receipt))
	_, err = receiveAgent[*agentwire.ReceiptAck](wire)
	check(t, err)
	var completed, advanced int
	f.query("SELECT count(*) FROM work_receipts WHERE phase='Completed'", &completed)
	f.query("SELECT count(*) FROM operation_steps WHERE completed_at IS NOT NULL", &advanced)
	if completed != 1 || advanced != 0 {
		t.Fatalf("completed reports=%d, advanced steps=%d", completed, advanced)
	}
	f.assertOperationHistoryHold()
}

func TestR2IdentityQuarantineSurvivesGatewayRestart(t *testing.T) {
	f := r2RecoveryFixture(t)
	wire, _, _ := f.authenticatedStream(f.ctx)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	f.assertQuarantined()
	f.docker("restart", f.roles["gateway"])
	f.waitGateway()
	f.assertQuarantined()
	f.releaseQuarantine()
	resumed, _, _ := f.authenticatedStream(f.ctx)
	defer func() { _ = resumed.CloseRequest(); _ = resumed.CloseResponse() }()
}

func (f *r2Fixture) assertQuarantined() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	wire := f.openHello(ctx)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	if frame, err := wire.Receive(); err == nil {
		f.t.Fatalf("quarantined node received %T", frame)
	}
}

func (f *r2Fixture) releaseQuarantine() {
	f.t.Helper()
	var detected time.Time
	f.query("SELECT detected_at FROM agent_identity_quarantines WHERE agent_id=$1 AND released_at IS NULL", &detected, r2Agent)
	var allowed bool
	f.query("SELECT bool_or(has_function_privilege(role, 'codename.release_agent_identity_quarantine(uuid,uuid,uuid,bigint,bigint,timestamptz,text)', 'EXECUTE')) FROM unnest(ARRAY['codename_gateway','codename_worker','codename_signer','codename_api','codename_recovery']) AS roles(role)", &allowed)
	if allowed {
		f.t.Fatal("runtime role may release quarantines")
	}
	f.sql("SET ROLE codename_migrator")
	var released bool
	const release = "SELECT release_agent_identity_quarantine($1,$2,$3,2,1,$4,'operator confirmed the node')"
	f.query(release, &released, r2Installation, r2Org, r2Agent, detected.Add(-time.Second))
	if released {
		f.t.Fatal("stale quarantine confirmation released the node")
	}
	f.query(release, &released, r2Installation, r2Org, r2Agent, detected)
	f.sql("RESET ROLE")
	if !released {
		f.t.Fatal("operator did not release the quarantine")
	}
}

func TestR2GatewayRejectsPublicTLSKey(t *testing.T) {
	f := r2RecoveryFixture(t)
	f.docker("stop", f.roles["gateway"])
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chmod", roleImage, "0644", "/lab/gateway.key")
	f.docker("start", f.roles["gateway"])
	f.wait("gateway rejects public TLS key", func() bool {
		return strings.TrimSpace(f.docker("inspect", "-f", "{{.State.Status}}/{{.State.ExitCode}}", f.roles["gateway"])) == "exited/2"
	})
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chmod", roleImage, "0640", "/lab/gateway.key")
	f.docker("start", f.roles["gateway"])
	f.waitGateway()
}

func (f *r2Fixture) waitGateway() {
	f.t.Helper()
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	f.wait("gateway listener", func() bool {
		req := must(http.NewRequestWithContext(f.ctx, http.MethodGet, "http://"+f.gateway, nil))
		res, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusBadRequest
	})
}
