//go:build linux && integration

package e2e

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
)

func TestE2E02(t *testing.T) {
	s := startFullStack(t)
	daemon := s.daemons()[0]
	registered, target := s.addServer(t, "enrolling-node", "workload")
	_, other := s.addServer(t, "unrelated-node", "workload")
	grant := s.grantEnrollment(t, registered, "workload")
	wrongTarget := s.layoutNode(t, "wrong-target", daemon, s.org, registered, other, grant)
	assertEnrollmentRefused(t, wrongTarget, wrongTarget.enroll(t, grant.token))

	var consumed bool
	var expiry time.Time
	require(t, s.admin.QueryRow(s.ctx, `SELECT consumed_at IS NOT NULL, expires_at FROM codename.enrollments
WHERE org_id=$1 AND id=$2`, s.org, grant.enrollment).Scan(&consumed, &expiry))
	if remaining := time.Until(expiry); consumed || remaining <= 0 || remaining > trust.TokenLifetime {
		t.Fatal("refused scope consumed the grant or the grant has an invalid lifetime")
	}

	nodes := []*stackNode{
		s.layoutNode(t, "candidate-a", daemon, s.org, registered, target, grant),
		s.layoutNode(t, "candidate-b", daemon, s.org, registered, target, grant),
	}
	runs := []*agentProcess{nodes[0].enroll(t, grant.token), nodes[1].enroll(t, grant.token)}
	winner := -1
	s.wait("one enrollment to present its fingerprint", "gateway", func() bool {
		for i, run := range runs {
			if bytes.Contains(run.text(), []byte("is waiting for approval")) {
				winner = i
				return true
			}
		}
		return false
	})
	node, run := nodes[winner], runs[winner]
	assertEnrollmentRefused(t, nodes[1-winner], runs[1-winner])
	unenrolledNode(t, node)
	if issued := s.issuance(t); issued["agents"] != 0 || issued["agent_certificates"] != 0 {
		t.Fatalf("identity was issued before operator approval: %v", issued)
	}

	node.approve(t, run.fingerprint(t))
	if code := run.exit(t); code != 0 {
		t.Fatalf("approved enrollment exited %d: %s", code, redacted(run.text()))
	}
	node.connect(t)
	session, pair := node.identity(t)
	roots := x509.NewCertPool()
	ca, err := x509.ParseCertificate(s.nodeCA)
	require(t, err)
	roots.AddCert(ca)
	leaf := pair.Leaf
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	require(t, err)
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:1:1", s.installation, s.org, node.agent, node.target)
	if session["AgentID"] != node.agent.String() || session["EnrollmentGeneration"] != float64(1) ||
		len(pair.Certificate) != 2 || sha256.Sum256(pair.Certificate[1]) != s.nodeCAFingerprint() ||
		len(leaf.URIs) != 1 || leaf.URIs[0].String() != uri || leaf.NotAfter.Sub(leaf.NotBefore) > trust.CertificateLifetime ||
		leaf.NotAfter.Sub(leaf.NotBefore) <= 0 || len(leaf.ExtKeyUsage) != 1 {
		t.Fatal("the mTLS leaf did not bind the approved identity, CA and client-only lifetime")
	}
	var roles []string
	require(t, s.admin.QueryRow(s.ctx, `SELECT approved_roles::text[] FROM codename.agents WHERE org_id=$1 AND id=$2 AND target_id=$3`,
		s.org, node.agent, target).Scan(&roles))
	if !slices.Equal(roles, []string{"workload"}) || !node.session.running() {
		t.Fatalf("the gateway did not keep the one authorized workload session (roles %v)", roles)
	}
	if issued := s.issuance(t); issued["agents"] != 1 || issued["agent_certificates"] != 1 {
		t.Fatalf("the grant did not issue exactly one identity: %v", issued)
	}
	assertRoleCanaries(t, s)
	t.Log("대상 범위 거부, 동시 등록 1회 소비, 지문 승인 및 실제 mTLS 체크포인트 확인")
}

func assertEnrollmentRefused(t *testing.T, n *stackNode, run *agentProcess) {
	t.Helper()
	if code := run.exit(t); code != 2 || !bytes.Contains(run.text(), []byte("enrollment was refused")) {
		t.Fatalf("%s was not refused: exit %d: %s", n.name, code, redacted(run.text()))
	}
	unenrolledNode(t, n)
}

func assertRoleCanaries(t *testing.T, s *fullStack) {
	t.Helper()
	if leaks := s.leakedCanaries(t); len(leaks) > 0 {
		t.Fatalf("credentials appeared on %v", leaks)
	}
}

func TestE2E14(t *testing.T) {
	s := startFullStack(t)
	node := s.enrollNode(t, "retiring-node", s.daemons()[0])
	org := "/api/v1/organizations/" + s.org
	serverPath, agentPath := org+"/servers/"+node.server.String(), org+"/agents/"+node.agent.String()
	var host server.Server
	decode(t, s.api.call(t, http.MethodGet, serverPath, s.owner.session, nil, nil), http.StatusOK, "read the live server", &host)
	removePath := serverPath + "/remove/plan"
	remove := server.BaseGeneration{BaseGeneration: int(host.Metadata.Generation)}
	blocked := s.plan(t, removePath, remove)
	if !bytes.Contains(blocked.body, []byte("live-agent")) {
		t.Fatal("decommission review omitted the live agent")
	}
	refused(t, s.apply(t, blocked), http.StatusConflict, "E-RES-002")

	var agent server.Agent
	decode(t, s.api.call(t, http.MethodGet, agentPath, s.owner.session, nil, nil), http.StatusOK, "read the live agent", &agent)
	revokePath := agentPath + "/revoke/plan"
	revoke := server.AgentRevokePlan{BaseGeneration: int(agent.Metadata.Generation), Compromised: true, Reason: "retire the fixture node"}
	planned := s.plan(t, revokePath, revoke)
	for _, subject := range []string{"ApplyStepUpRequired", "sealing-key", "certificate"} {
		if !bytes.Contains(planned.body, []byte(subject)) {
			t.Fatalf("revocation review omitted %s", subject)
		}
	}
	refused(t, s.apply(t, planned), http.StatusForbidden, "E-AUTH-003")
	secret := fresh("fixture-secret")
	s.canary("retirement secret", []byte(secret))
	s.planApply(t, org+"/secret-refs/value/plan", map[string]any{
		"key": "RETIREMENT_CHECK", "purpose": "runtime", "value": secret, "baseGeneration": 0,
	})
	_, err := node.daemon.Docker(s.ctx, "volume", "create", "retirement-retained")
	require(t, err)
	var secrets server.SecretRefPage
	decode(t, s.api.call(t, http.MethodGet, org+"/secret-refs", s.owner.session, nil, nil), http.StatusOK, "list secret metadata before retirement", &secrets)
	if len(secrets.Items) != 1 {
		t.Fatal("retirement needs a secret metadata control")
	}
	before := node.engineState(t)

	if !node.session.running() {
		t.Fatal("the agent disconnected before revocation")
	}
	revoked := s.planApply(t, revokePath, revoke)
	if revoked.Status == nil || revoked.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatal("revocation did not succeed in its apply transaction")
	}
	var started time.Time
	require(t, s.admin.QueryRow(s.ctx, `SELECT revoked_at FROM codename.agents WHERE org_id=$1 AND id=$2`, s.org, node.agent).Scan(&started))
	deadline := time.NewTimer(max(0, 60*time.Second-time.Since(started)))
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for !bytes.Contains(node.session.text(), []byte("agent stream ended code=permission_denied")) {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("the online node did not lose its gateway stream within 60 seconds")
		}
	}
	elapsed := time.Since(started)
	if elapsed > 60*time.Second {
		t.Fatalf("gateway stream remained open for %s", elapsed)
	}
	removed := s.planApply(t, removePath, remove)
	if removed.Status == nil || removed.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatal("decommission did not succeed in its apply transaction")
	}
	decode(t, s.api.call(t, http.MethodGet, serverPath, s.owner.session, nil, nil), http.StatusOK, "read the retired server", &host)
	if host.Status == nil || host.Status.Phase != server.CommonPhaseDecommissioned {
		t.Fatal("the retired server was not decommissioned")
	}
	var remaining server.SecretRefPage
	decode(t, s.api.call(t, http.MethodGet, org+"/secret-refs", s.owner.session, nil, nil), http.StatusOK, "list secret metadata after retirement", &remaining)
	if !reflect.DeepEqual(secrets, remaining) || !slices.Equal(before, node.engineState(t)) {
		t.Fatal("retirement changed an unrelated secret or runtime resource")
	}
	var lateEnvelopes int
	require(t, s.admin.QueryRow(s.ctx, `SELECT count(*) FROM codename.signed_envelopes e
JOIN codename.step_signing_intents i USING (org_id, operation_id, step_no, sequence_no)
JOIN codename.agents a ON a.org_id=i.org_id AND a.id=i.agent_id
WHERE a.org_id=$1 AND a.id=$2 AND e.signed_at >= a.revoked_at`, s.org, node.agent).Scan(&lateEnvelopes))
	if lateEnvelopes != 0 {
		t.Fatalf("the revoked node acquired %d signatures", lateEnvelopes)
	}
	assertRoleCanaries(t, s)
	t.Logf("온라인 스트림 종료 %s, 새 노드 작업 서명 0, 해체 뒤 시크릿·엔진 인벤토리 유지", elapsed)
}
