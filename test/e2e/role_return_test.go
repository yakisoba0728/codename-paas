//go:build linux && integration

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

func TestE2E23(t *testing.T) {
	var issuer ed25519.PrivateKey
	s := startFullStack(t, func(s *fullStack) {
		seed, err := os.ReadFile(filepath.Join(s.dir, "signer/node-ca.seed"))
		require(t, err)
		defer clear(seed)
		// The fixture changes only the simulated input validity window. The product's signer
		// owns every challenge and approval and issues the new generation itself.
		issuer = ed25519.NewKeyFromSeed(seed)
		t.Cleanup(func() { clear(issuer) })
	})
	n := s.enrollNode(t, "returning-node", s.daemons()[0])
	n.session.stop()
	initial := filepath.Join(n.dir, "node.pem")
	fingerprint := expireRoleCertificate(t, n, issuer, initial, 1)

	configFile := filepath.Join(n.dir, "session.json")
	original, err := os.ReadFile(configFile)
	require(t, err)
	var config map[string]any
	require(t, json.Unmarshal(original, &config))
	config["TrustGeneration"] = 2
	modified, err := json.Marshal(config)
	require(t, err)
	require(t, os.WriteFile(configFile, modified, 0o600))
	assertReturnRefused(t, n, 1)
	require(t, os.WriteFile(configFile, original, 0o600))

	// Model an already quarantined node without running a second copy of its identity.
	incident := newWorkID(t)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.agent_identity_quarantines
(installation_id,org_id,agent_id,trust_generation,enrollment_generation,incident_id,previous_certificate_fingerprint,
 previous_remote_address,incoming_certificate_fingerprint,incoming_remote_address)
VALUES ($1,$2,$3,1,1,$4,$5,'192.0.2.10',$5,'192.0.2.11')`, s.installation, s.org, n.agent, incident, fingerprint[:])
	require(t, err)
	n.startWorkload(t)
	var request work.ID
	var csr []byte
	n.session.until(t, "the expired node's pending return request", func() bool {
		err := s.admin.QueryRow(s.ctx, `SELECT id,csr_fingerprint FROM codename.enrollments
WHERE org_id=$1 AND agent_id=$2 AND target_id=$3 AND trust_generation=1 AND phase='Pending' AND revoked_at IS NULL`,
			s.org, n.agent, n.target).Scan(&request, &csr)
		if errors.Is(err, pgx.ErrNoRows) {
			return false
		}
		require(t, err)
		return true
	})
	path := "/api/v1/organizations/" + s.org + "/enrollments/" + request.String()
	var state enrollmentState
	decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "read the return approval request", &state)
	digest := work.Digest(csr)
	if state.Phase != "Pending" || state.Fingerprint != "sha256:"+digest.String() {
		t.Fatal("the product did not present the new CSR to the operator")
	}
	input := server.EnrollmentApprovalInput{Fingerprint: state.Fingerprint, BaseGeneration: state.Generation}
	org := parseID(t, s.org)
	approve := func(incident work.ID) apiReply {
		proof := s.stepUp(t, "approveEnrollment", request, trust.EnrollmentApprovalDigest(request, org, digest, incident))
		return s.api.call(t, http.MethodPost, path+"/approve", s.owner.session, input, idempotentWith(proof))
	}
	refused(t, approve(work.ID{}), http.StatusConflict, "E-PLAN-003")
	assertReturnGeneration(t, n, 1)
	input.QuarantineIncidentId = new(server.UID(incident))
	decode(t, approve(incident), http.StatusOK, "approve return with quarantine release", &state)
	if state.Phase != "Approved" {
		t.Fatal("return did not carry operator approval")
	}
	n.session.until(t, "a live checkpoint at the returned enrollment generation", func() bool {
		var connected bool
		require(t, s.admin.QueryRow(s.ctx, `SELECT EXISTS (
SELECT FROM codename.agent_progress_checkpoints p JOIN codename.agent_certificates c
USING (org_id, agent_id, trust_generation, enrollment_generation)
WHERE p.org_id=$1 AND p.agent_id=$2 AND p.enrollment_generation=2 AND p.observed_at > c.activated_at)`,
			s.org, n.agent).Scan(&connected))
		return connected
	})
	assertReturnGeneration(t, n, 2)
	returned := filepath.Join(n.dir, "state", "node-2.pem")
	pair, err := tls.LoadX509KeyPair(returned, filepath.Join(n.dir, "node.key"))
	require(t, err)
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:2:1", s.installation, s.org, n.agent, n.target)
	if len(pair.Leaf.URIs) != 1 || pair.Leaf.URIs[0].String() != uri || !time.Now().Before(pair.Leaf.NotAfter) {
		t.Fatal("the renewed certificate lost the original agent ID or target")
	}
	n.session.stop()
	s.planApply(t, "/api/v1/organizations/"+s.org+"/agents/"+n.agent.String()+"/revoke/plan",
		server.AgentRevokePlan{BaseGeneration: 2, Compromised: true, Reason: "retire the returned fixture identity"})
	expireRoleCertificate(t, n, issuer, returned, 2)
	assertReturnRefused(t, n, 2)
	assertRoleCanaries(t, s)
	t.Log("격리 해제에 결속된 사람 승인 뒤 같은 에이전트가 세대 2로 복귀하고, 다른 신뢰 세대와 폐기 뒤 복귀를 거부함")
}

func expireRoleCertificate(t *testing.T, n *stackNode, issuer ed25519.PrivateKey, path string, generation int) work.Digest {
	t.Helper()
	s := n.s
	pair, err := tls.LoadX509KeyPair(path, filepath.Join(n.dir, "node.key"))
	require(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	root, err := x509.ParseCertificate(s.nodeCA)
	require(t, err)
	leaf := *pair.Leaf
	leaf.NotBefore, leaf.NotAfter = now.Add(-30*time.Minute), now.Add(-time.Minute)
	expired, err := x509.CreateCertificate(rand.Reader, &leaf, root, leaf.PublicKey, issuer)
	require(t, err)
	require(t, os.WriteFile(path, append(pemBlock("CERTIFICATE", expired), pemBlock("CERTIFICATE", s.nodeCA)...), 0o600))
	updated, err := s.admin.Exec(s.ctx, `UPDATE codename.agent_certificates
SET certificate_chain_der=$5,issued_at=$6,expires_at=$7,activated_at=$6
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=$3 AND serial=$4`, s.org, n.agent, generation,
		leaf.SerialNumber.Bytes(), append(expired, s.nodeCA...), leaf.NotBefore, leaf.NotAfter)
	require(t, err)
	if updated.RowsAffected() != 1 {
		t.Fatal("the expired input must replace exactly one fixture certificate")
	}
	return sha256.Sum256(expired)
}

func assertReturnGeneration(t *testing.T, n *stackNode, generation int) {
	t.Helper()
	var actual, certificates int
	require(t, n.s.admin.QueryRow(n.s.ctx, `SELECT a.enrollment_generation, (SELECT count(*) FROM codename.agent_certificates c
 WHERE (c.org_id,c.agent_id)=(a.org_id,a.id)) FROM codename.agents a WHERE a.org_id=$1 AND a.id=$2`, n.org, n.agent).Scan(&actual, &certificates))
	if actual != generation || certificates != generation {
		t.Fatalf("agent enrollment generation %d and %d certificates, want %d of each", actual, certificates, generation)
	}
}

func assertReturnRefused(t *testing.T, n *stackNode, generation int) {
	t.Helper()
	var mark int64
	require(t, n.s.admin.QueryRow(n.s.ctx, `SELECT coalesce(max(id),0) FROM codename.installation_audit`).Scan(&mark))
	n.startWorkload(t)
	n.session.until(t, "the enrollment listener received a return attempt", func() bool {
		var attempts int
		require(t, n.s.admin.QueryRow(n.s.ctx, `SELECT count(*) FROM codename.installation_audit
WHERE id>$1 AND action='agent.enrollment.intake' AND decision='allowed' AND safe_fields->>'procedure'='Return'`, mark).Scan(&attempts))
		return attempts >= 2
	})
	n.session.stop()
	assertReturnGeneration(t, n, generation)
	var pending int
	require(t, n.s.admin.QueryRow(n.s.ctx, `SELECT count(*) FROM codename.enrollments
WHERE org_id=$1 AND agent_id=$2 AND phase='Pending' AND revoked_at IS NULL`, n.org, n.agent).Scan(&pending))
	if pending != 0 {
		t.Fatal("a denied return produced a live approval request")
	}
}
