//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

// TestR2ReturnApprovalOverREST returns an expired node through the management API of the shipped api role, with
// nothing seeded between the request and the certificate. The node enrolls with the shipped command and a REST
// approval. Once its certificate expires, the shipped agent proves the return, the shipped signer records the request,
// a person approves it with a step-up bound to trust.EnrollmentApprovalDigest, and the agent receives the next
// certificate and reconnects. Proofs made for another CSR or agent's request are not consumed, and a return approval
// whose consumed intent names another CSR gets the other expired agent no certificate. A second session of the returned
// identity then quarantines it; the quarantined node still records its next return, a proof made for another incident
// is not consumed, and the approval that names and releases the incident issues it.
func TestR2ReturnApprovalOverREST(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	root := buildR2(t)
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r2i-", UnixSocket: true})
	f := r2Setup(t, ctx, root, work.Digest{1})
	f.startRoles()
	daemon := newNode(t, ctx, labs[0], 0)
	socket := strings.TrimPrefix(daemon.engine.DaemonHost(), "unix://")
	human := f.restApprover(7)
	org := r2ID(r2Org)

	node := f.enrollingNode("returning")
	agent, _, token := f.mintEnrollmentToken()
	enrollment := node.enroll(token)
	enrollment.waitFor("is waiting for approval")
	csr := enrollment.fingerprint()
	bearer, proof := human.stepUp(r2Org, agent, trust.EnrollmentApprovalDigest(agent, org, csr, work.ID{}))
	if status, code := human.approve(bearer, proof, agent, csr, human.generation(agent), work.ID{}); status != http.StatusOK {
		t.Fatalf("enrollment approval returned %d %s", status, code)
	}
	if code := enrollment.exit(); code != 0 {
		t.Fatalf("approved enrollment: exit %d: %s", code, enrollment.output())
	}
	node.assertEnrolled(agent)
	config := filepath.Join(node.dir, "session.json")
	runtime := r2Config{"role": "workload", "runtime": "docker", "installationId": r2Installation,
		"targetId": r2Target, "agentId": agent.String(), "dockerSocket": socket}
	stop := f.runAgent(config, runtime, filepath.Join(node.dir, "agent.log"))
	f.waitSession("enrolled agent session", agent, 1)
	stop()
	t.Log("출시 codename-agent enroll -> REST 승인 -> 인증서 수령 -> 7443 세션과 signer 체크포인트")

	f.captureReplayAtReturn(agent.String())

	// The node's certificate and the seeded agent's expire. The seeded agent's return request is another agent's.
	peer := r2Peer{agent: agent.String(), certificate: filepath.Join(node.dir, "node.pem"), key: filepath.Join(node.dir, "node.key"),
		journal: filepath.Join(node.dir, "journal.db"), enrollment: 1}
	f.replacePeerCertificate(peer, -2*time.Hour, -time.Minute)
	expired := f.peerFingerprint(peer)
	f.expireCertificate()
	f.mkdir("return", 0o700)
	stopSeeded := f.startAgentWithReturn(socket, true)
	stop = f.runAgent(config, runtime, filepath.Join(node.dir, "return.log"))
	request := f.returnRequest(filepath.Join(node.dir, "state"), agent)
	other := f.returnRequest(filepath.Join(f.root, "return"), r2ID(r2Agent))
	f.assertIdentity(agent.String(), 1, 1)
	f.assertIdentity(r2Agent, 2, 1)
	t.Log("만료된 두 에이전트의 7444 RETURN 증명 -> signer가 에이전트마다 Pending 복귀 요청 1건 기록, 새 인증서 0건")

	generation := human.generation(request.id)
	for _, refused := range []struct {
		name   string
		target work.ID
		intent work.Digest
	}{
		{"another CSR", request.id, trust.EnrollmentApprovalDigest(request.id, org, other.csr, work.ID{})},
		{"another agent's request", other.id, trust.EnrollmentApprovalDigest(other.id, org, other.csr, work.ID{})},
	} {
		bearer, proof := human.stepUp(r2Org, refused.target, refused.intent)
		if status, code := human.approve(bearer, proof, request.id, request.csr, generation, work.ID{}); status != http.StatusForbidden || code != "E-AUTH-003" {
			t.Fatalf("%s: approval returned %d %s", refused.name, status, code)
		}
		human.assertUnapproved(request.id, agent)
	}
	t.Log("다른 CSR·다른 이전 에이전트의 요청으로 결속한 step-up 증명은 소비되지 않음: 403 E-AUTH-003, 승인 행·MFA 소비 0")

	// The api role alone can write a return request's decision, its return approval and an MFA consumption. The signer
	// recomputes the intent from the rows, so a consumption bound to another CSR leaves the seeded agent expired.
	forged := must((id.Random{}).New())
	f.approveReplacement(forged, "return", f.identity(), other.key, other.csr,
		trust.EnrollmentApprovalDigest(other.id, org, request.csr, work.ID{}), other.id)
	if row := f.signerReturnApproval(r2Agent, forged); row.Request != other.id || row.CSR != other.csr ||
		row.Intent == trust.EnrollmentApprovalDigest(row.Request, org, row.CSR, row.Incident) {
		t.Fatalf("the signer's lookup leaves more than the intent to refuse the forged approval: %+v", row)
	}

	intent := trust.EnrollmentApprovalDigest(request.id, org, request.csr, work.ID{})
	bearer, proof = human.stepUp(r2Org, request.id, intent)
	if status, code := human.approve(bearer, proof, request.id, request.csr, generation, work.ID{}); status != http.StatusOK {
		t.Fatalf("return approval returned %d %s", status, code)
	}
	f.waitSession("returned node reconnects on the next generation", agent, 2)
	f.assertReturned(node, agent, request, intent, expired, 2)
	f.assertReplayClearedAtReturn(agent.String())
	f.assertIdentity(agent.String(), 2, 2)
	t.Log("출시 api REST 복귀 승인(step-up 의도 = EnrollmentApprovalDigest) -> 출시 signer 발급 -> 에이전트가 세대 2 인증서로 7443 재연결, 시드 없음")

	// The node now speaks only on 7443, so every return that the enrollment listener admits from here on is the seeded
	// agent's. Only a proof under an expired challenge and the challenge request after it reach the signer without a
	// proof it can judge, and at most four of those come in a row; the agent sends each call after the last one returned.
	f.waitReturnIntakes(f.auditMark(), 6)
	var unused bool
	f.query("SELECT consumed_at IS NULL FROM agent_replacement_approvals WHERE id=$1", &unused, forged.String())
	if !unused {
		t.Fatal("the signer consumed a return approval whose intent names another CSR")
	}
	f.assertIdentity(r2Agent, 2, 1)
	stopSeeded()
	t.Log("다른 CSR의 의도로 소비된 MFA를 단 복귀 승인 행: signer 자체 조회의 SQL 조건은 모두 통과, 시드 에이전트의 RETURN이 signer에 6회 도달한 뒤에도 소비·발급 0 -> 행 값 재계산이 거부")

	// A second session of the returned identity quarantines it while the agent holds its session. The node then holds a
	// renewed certificate that expires; the return challenge names the certificate it issued, which stays. The
	// quarantined node may record its return; only the approval releasing the incident issues.
	peer.certificate, peer.enrollment = filepath.Join(node.dir, "state", "node-2.pem"), 2
	incident := f.quarantinePeer(peer)
	stop()
	f.renewPeerCertificate(peer, -2*time.Hour, -time.Minute)
	expired = f.peerFingerprint(peer)
	check(t, os.Remove(filepath.Join(node.dir, "state", "return-request.json")))
	f.runAgent(config, runtime, filepath.Join(node.dir, "quarantined.log"))
	quarantined := f.returnRequest(filepath.Join(node.dir, "state"), agent)
	f.assertIdentity(agent.String(), 2, 3)
	t.Log("격리+만료 노드의 7444 RETURN 증명 -> signer가 복귀 요청 기록, 새 인증서 0건")

	generation = human.generation(quarantined.id)
	bearer, proof = human.stepUp(r2Org, quarantined.id,
		trust.EnrollmentApprovalDigest(quarantined.id, org, quarantined.csr, must((id.Random{}).New())))
	if status, code := human.approve(bearer, proof, quarantined.id, quarantined.csr, generation, incident); status != http.StatusForbidden || code != "E-AUTH-003" {
		t.Fatalf("another incident: approval returned %d %s", status, code)
	}
	human.assertUnapproved(quarantined.id, agent)
	t.Log("다른 사건으로 결속한 step-up 증명은 소비되지 않음: 403 E-AUTH-003, 격리 유지, 승인 행·MFA 소비 0")
	intent = trust.EnrollmentApprovalDigest(quarantined.id, org, quarantined.csr, incident)
	bearer, proof = human.stepUp(r2Org, quarantined.id, intent)
	if status, code := human.approve(bearer, proof, quarantined.id, quarantined.csr, generation, incident); status != http.StatusOK {
		t.Fatalf("quarantined return approval returned %d %s", status, code)
	}
	f.waitSession("released node reconnects on the next generation", agent, 3)
	f.assertReturned(node, agent, quarantined, intent, expired, 3)
	f.assertIdentity(agent.String(), 3, 4)
	var released bool
	f.query(`SELECT q.released_at IS NOT NULL AND q.release_mfa_challenge_id=ap.mfa_challenge_id
FROM agent_replacement_approvals ap JOIN agent_identity_quarantines q ON (q.org_id,q.incident_id)=(ap.org_id,ap.quarantine_incident_id)
WHERE ap.enrollment_id=$1 AND q.incident_id=$2`, &released, quarantined.id.String(), incident.String())
	if !released {
		t.Fatal("the return approval does not name the incident its proof released")
	}
	t.Log("사건을 명시한 REST 복귀 승인 -> 같은 MFA로 격리 해제 -> signer 발급 -> 세대 3 인증서로 7443 재연결")
}

// r2ReturnRequest is what an expired node stages and the signer records for a person to approve.
type r2ReturnRequest struct {
	id       work.ID
	csr, key work.Digest
}

// returnRequest reads the CSR and sealing key that the expired agent staged in dir and waits for the signer to record
// them as the agent's open return request: a Pending enrollment of the agent's target, roles and trust generation,
// submitted with no token that anyone could redeem, that expires within a day. The agents on this host share the
// enrollment listener's limit of twelve calls a minute from one address, so the wait covers a full window.
func (f *r2Fixture) returnRequest(dir string, agent work.ID) r2ReturnRequest {
	f.t.Helper()
	path := filepath.Join(dir, "return-request.json")
	f.wait("expired agent stages a return request", func() bool { _, err := os.Stat(path); return err == nil })
	var staged struct{ CSRDigest, KeyID string }
	check(f.t, json.Unmarshal([]byte(f.source(path)), &staged))
	request := r2ReturnRequest{csr: work.Digest(must(hex.DecodeString(staged.CSRDigest))), key: work.Digest(must(hex.DecodeString(staged.KeyID)))}
	f.waitWithin(r2EnrollmentPatience, "signer records the return request", func() bool {
		var raw string
		err := f.admin.QueryRow(f.ctx, `
SELECT e.id::text FROM enrollments e JOIN agents a ON (a.org_id,a.id)=(e.org_id,e.agent_id)
WHERE e.agent_id=$1 AND e.phase='Pending' AND e.revoked_at IS NULL AND e.csr_fingerprint=$2 AND sha256(e.delivery_public_key)=$3
  AND e.target_id=a.target_id AND e.requested_roles=a.approved_roles AND e.trust_generation=a.trust_generation
  AND e.consumed_at IS NOT NULL AND e.token_mac=sha256(convert_to('codename/return-request/v1:' || e.id::text,'UTF8'))
  AND e.expires_at<=statement_timestamp()+interval '24 hours'`, agent.String(), request.csr[:], request.key[:]).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return false
		}
		check(f.t, err)
		request.id = r2ID(raw)
		return true
	})
	return request
}

// quarantinePeer opens a second session of the node while its agent holds one. The gateway refuses it and the signer
// records an open identity incident, which it returns.
func (f *r2Fixture) quarantinePeer(peer r2Peer) work.ID {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	wire, _, _ := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	if frame, err := wire.Receive(); err == nil || ctx.Err() != nil {
		f.t.Fatalf("signer did not deny the duplicate after journal confirmation: %T, %v", frame, err)
	}
	var incident string
	f.wait("signer records the identity incident", func() bool {
		err := f.admin.QueryRow(f.ctx, "SELECT incident_id::text FROM agent_identity_quarantines WHERE agent_id=$1 AND released_at IS NULL",
			peer.agent).Scan(&incident)
		if errors.Is(err, pgx.ErrNoRows) {
			return false
		}
		check(f.t, err)
		return true
	})
	return r2ID(incident)
}

func (f *r2Fixture) peerFingerprint(peer r2Peer) work.Digest {
	f.t.Helper()
	return sha256.Sum256(must(tls.LoadX509KeyPair(peer.certificate, peer.key)).Leaf.Raw)
}

// signerReturnApproval reads a return approval through the signer's own lookup, which checks what the database holds:
// the consumed proof, its human and session, the approved request with its decision, CSR and sealing key, and the
// quarantine it may name.
func (f *r2Fixture) signerReturnApproval(agent string, slot work.ID) postgres.ReplacementApprovalRow {
	f.t.Helper()
	store := must(postgres.Open(f.ctx, f.dsns["signer"], postgres.Signer, 1))
	defer store.Close()
	scope := postgres.AgentScope{Installation: r2ID(r2Installation), Org: r2ID(r2Org), Agent: r2ID(agent)}
	var row postgres.ReplacementApprovalRow
	check(f.t, store.InAgentTx(f.ctx, scope, false, func(tx *postgres.AgentTx) error {
		var err error
		row, err = tx.ReplacementApproval(f.ctx, slot, "return")
		return err
	}))
	return row
}

// auditMark is the newest installation audit row.
func (f *r2Fixture) auditMark() int64 {
	f.t.Helper()
	var mark int64
	f.query("SELECT coalesce(max(id),0) FROM installation_audit", &mark)
	return mark
}

// waitReturnIntakes waits until the enrollment listener has admitted count return calls after the audit row mark. The
// listener admits twelve calls a minute from one address, so the wait covers more than a full window.
func (f *r2Fixture) waitReturnIntakes(mark int64, count int) {
	f.t.Helper()
	f.waitWithin(2*r2EnrollmentPatience, "the enrollment listener admits returns", func() bool {
		var admitted int
		f.query(`SELECT count(*) FROM installation_audit WHERE id>$1 AND action='agent.enrollment.intake'
  AND decision='allowed' AND safe_fields->>'procedure'='Return'`, &admitted, mark)
		return admitted >= count
	})
}

// waitSession waits for a session of the agent at the enrollment generation that began after its current certificate
// was activated, so the checkpoint that a return carries over does not count. A returning agent reaches the signer
// through the shared enrollment listener first, so the wait covers a full window of its limit.
func (f *r2Fixture) waitSession(label string, agent work.ID, generation int) {
	f.t.Helper()
	f.waitWithin(r2EnrollmentPatience, label, func() bool {
		var connected bool
		f.query(`SELECT EXISTS (SELECT FROM agent_progress_checkpoints p
WHERE p.agent_id=$1 AND p.enrollment_generation=$2 AND p.observed_at>(SELECT max(c.activated_at) FROM agent_certificates c
    WHERE (c.org_id,c.agent_id,c.enrollment_generation)=(p.org_id,p.agent_id,p.enrollment_generation)))`,
			&connected, agent.String(), generation)
		return connected
	})
}

// assertIdentity finds the agent at the enrollment generation, holding that many certificates.
func (f *r2Fixture) assertIdentity(agent string, generation, certificates int) {
	f.t.Helper()
	var held bool
	f.query(`SELECT a.enrollment_generation=$2 AND (SELECT count(*) FROM agent_certificates c WHERE c.agent_id=a.id)=$3
FROM agents a WHERE a.id=$1`, &held, agent, generation, certificates)
	if !held {
		f.t.Fatalf("agent %s is not at enrollment generation %d with %d certificates", agent, generation, certificates)
	}
}

// assertReturned finds the approval the person made consumed with its challenge, naming the expired certificate and
// the consumed intent, and the node holding the certificate of the generation for its own key.
func (f *r2Fixture) assertReturned(node *r2EnrollingNode, agent work.ID, request r2ReturnRequest, intent, expired work.Digest, generation uint64) {
	f.t.Helper()
	var slot string
	var previous, consumed []byte
	f.query(`SELECT ap.id::text FROM agent_replacement_approvals ap WHERE ap.enrollment_id=$1 AND ap.purpose='return'`,
		&slot, request.id.String())
	f.query(`SELECT ap.previous_certificate::bytea FROM agent_replacement_approvals ap WHERE ap.id=$1`, &previous, slot)
	f.query(`SELECT m.action_intent_digest::bytea FROM agent_replacement_approvals ap
JOIN mfa_consumptions m ON (m.challenge_id,m.session_id)=(ap.mfa_challenge_id,ap.approver_session_id)
WHERE ap.id=$1 AND m.action='approveEnrollment'`, &consumed, slot)
	if !bytes.Equal(previous, expired[:]) || !bytes.Equal(consumed, intent[:]) {
		f.t.Fatalf("return approval names certificate %x and intent %x", previous, consumed)
	}
	f.assertReplacement(r2ID(slot), generation, request.key)
	pair := must(tls.LoadX509KeyPair(filepath.Join(node.dir, "state", fmt.Sprintf("node-%d.pem", generation)), filepath.Join(node.dir, "node.key")))
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:%d:1", r2Installation, r2Org, agent, r2Target, generation)
	if len(pair.Certificate) != 2 || sha256.Sum256(pair.Certificate[1]) != f.caDigest || len(pair.Leaf.URIs) != 1 ||
		pair.Leaf.URIs[0].String() != uri || !time.Now().Before(pair.Leaf.NotAfter) {
		f.t.Fatal("the returned node holds no certificate of the next generation")
	}
}

// Capture the return update itself, before the new stream confirms its checkpoint.
func (f *r2Fixture) captureReplayAtReturn(agent string) {
	f.t.Helper()
	f.sql(`CREATE TABLE return_replay_evidence (agent_id uuid, replay_cleared boolean);
CREATE FUNCTION codename.capture_return_replay() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=codename,pg_catalog AS $$
BEGIN
  INSERT INTO return_replay_evidence VALUES (NEW.agent_id, num_nonnulls(NEW.renewal_replay_session,
    NEW.renewal_replay_for, NEW.renewal_replay_until, NEW.renewal_replay_through, NEW.renewal_replay_after)=0);
  RETURN NEW;
END; $$;
CREATE TRIGGER capture_return_replay AFTER UPDATE ON agent_progress_checkpoints
FOR EACH ROW WHEN (OLD.enrollment_generation <> NEW.enrollment_generation)
EXECUTE FUNCTION codename.capture_return_replay()`)
	f.sql(`UPDATE agent_progress_checkpoints SET renewal_replay_session=gen_random_uuid(),
renewal_replay_for=active_session_id, renewal_replay_until=now()+interval '1 hour',
renewal_replay_through=2, renewal_replay_after=0 WHERE agent_id=$1`, agent)
}

func (f *r2Fixture) assertReplayClearedAtReturn(agent string) {
	f.t.Helper()
	var cleared bool
	f.query("SELECT replay_cleared FROM return_replay_evidence WHERE agent_id=$1", &cleared, agent)
	if !cleared {
		f.t.Fatal("return carried the previous session's replay authorization")
	}
}
