//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5/pgconn"
)

func enrollmentEnvironment(t *testing.T) []string {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	now := time.Now()
	template := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, private)
	require(t, err)
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "enrollment-ca.pem"), filepath.Join(dir, "enrollment-key")
	require(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	mac := make([]byte, 32)
	rand.Read(mac)
	defer clear(mac)
	require(t, os.WriteFile(key, mac, 0o600))
	return []string{"CODENAME_ENROLLMENT_URL=https://enrollment.example.test:7444",
		"CODENAME_ENROLLMENT_CA_FILE=" + cert, "CODENAME_ENROLLMENT_TOKEN_KEY_FILE=" + key}
}

func (s *surfaces) enrollmentToken(t *testing.T, signerDSN string) {
	t.Helper()
	hierarchy := *s.hierarchyFixture
	hierarchy.token = s.newEnrollmentSession(t)
	fixture := *s
	fixture.hierarchyFixture = &hierarchy
	fixture.checkEnrollmentToken(t, signerDSN)
}

func (s *surfaces) newEnrollmentSession(t *testing.T) string {
	t.Helper()
	var challenge server.MFAChallenge
	s.call(t, false, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"account": apiAccount, "password": s.password,
	}, 200, &challenge)
	_, err := s.admin.Exec(s.ctx, "UPDATE codename.users SET last_totp_step=NULL WHERE id=$1", s.subject)
	require(t, err)
	var login server.SessionIssued
	s.call(t, false, http.MethodPost, "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": s.code(time.Now().Unix() / 30),
	}, 200, &login)
	return login.SessionToken
}

func (s *surfaces) seedWorkloadTarget(t *testing.T, name string) (work.ID, work.ID) {
	t.Helper()
	serverID, target := newFixtureID(t), newFixtureID(t)
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.servers(org_id,id,name,roles,network_provider)
VALUES($1,$2,$3,'{workload}','byo')`, s.orgID(), serverID, name)
	require(t, err)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.targets(org_id,id,runtime,server_id)
VALUES($1,$2,'docker',$3)`, s.orgID(), target, serverID)
	require(t, err)
	return serverID, target
}

func (s *surfaces) checkEnrollmentToken(t *testing.T, signerDSN string) {
	serverID, target := s.seedWorkloadTarget(t, "enrollment-token-fixture")
	path := s.org + "/tokens"
	input := server.EnrollmentTokenInput{Kind: "enrollment", Roles: []server.AgentRole{"workload"},
		TargetRef: server.TargetRef{Kind: "Server", Uid: server.UID(serverID)}}
	initial := s.enrollmentAudits(t)
	var rest server.TokenIssued
	proof := s.enrollmentProof(t, input)
	key := rand.Text()
	headers := map[string]string{"Idempotency-Key": key, "Codename-Step-Up": proof}
	response := s.send(s.ctx, false, http.MethodPost, path, s.token, input, headers)
	require(t, response.err)
	if response.status != 201 || response.headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("등록 토큰 발급 HTTP %d, 캐시 헤더 %q", response.status, response.headers.Get("Cache-Control"))
	}
	require(t, json.Unmarshal(response.body, &rest))
	s.callHeaders(t, false, http.MethodPost, path, s.token, input, headers, 409, nil)
	s.call(t, false, http.MethodGet, "/api/v1/auth/session", rest.Token, nil, 401, nil)
	s.checkEnrollmentRow(t, rest.Metadata, target, 600)
	if !strings.HasPrefix(rest.Token, "cdn_et_") || rest.EnrollmentURL == nil || rest.CaFingerprint == nil {
		t.Fatal("REST 응답에 등록 토큰과 고정 CA 정보가 필요함")
	}
	s.useEnrollmentOnce(t, signerDSN, work.ID(rest.Metadata.Uid))
	cliMetadata := s.cliEnrollmentToken(t, serverID)
	s.checkEnrollmentRow(t, cliMetadata, target, 120)
	s.runPublicMFAMutation(t, "revokeToken", "{}", "--org-id", s.orgID().String(), cliMetadata.Uid.String())
	s.rejectEnrollmentReuse(t, signerDSN, work.ID(cliMetadata.Uid))
	if counts := s.enrollmentAudits(t); counts[0]-initial[0] != 2 || counts[1]-initial[1] != 1 {
		t.Fatalf("등록 감사 변화 = %v -> %v", initial, counts)
	}
	s.checkEnrollmentDenials(t, path, input)
}

func (s *surfaces) checkEnrollmentDenials(t *testing.T, path string, input server.EnrollmentTokenInput) {
	t.Helper()
	body := input
	body.Roles = []server.AgentRole{"builder"}
	s.callHeaders(t, false, http.MethodPost, path, s.token, body,
		map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": s.enrollmentProof(t, body)}, 404, nil)
	body = input
	body.TtlSeconds = new(601)
	s.callHeaders(t, false, http.MethodPost, path, s.token, body,
		map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}, 422, nil)
	s.callHeaders(t, false, http.MethodPost, path, s.reader, input,
		map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}, 401, nil)
	mcp := s.mcp(t, s.reader, allToolsets)
	before := s.enrollmentAudits(t)
	reply := mcp.rpc("tools/call", map[string]any{"name": "token_create", "arguments": input})
	if reply.Error == nil || s.enrollmentAudits(t) != before {
		t.Fatal("MCP에서 사람 전용 발급을 호출할 수 있음")
	}
}

func (s *surfaces) enrollmentProof(t *testing.T, input server.EnrollmentTokenInput) string {
	t.Helper()
	body, err := json.Marshal(input)
	require(t, err)
	digest, err := requestproof.Digest(body)
	require(t, err)
	var challenge server.StepUpChallenge
	s.call(t, false, http.MethodPost, "/api/v1/auth/step-up/challenge", s.token,
		server.StepUpIntent{Operation: "createToken", OrgRef: new(server.UID(s.orgID())), RequestDigest: new("sha256:" + digest.String())}, 200, &challenge)
	_, err = s.admin.Exec(s.ctx, "UPDATE codename.users SET last_totp_step=NULL WHERE id=$1", s.subject)
	require(t, err)
	var proof server.StepUpProofIssued
	s.call(t, false, http.MethodPost, "/api/v1/auth/step-up/verify", s.token,
		server.StepUpProofInput{ChallengeId: challenge.ChallengeId, Totp: new(s.code(time.Now().Unix() / 30))}, 200, &proof)
	return strings.TrimPrefix(proof.Proof, "cdn_step_")
}

func (s *surfaces) cliEnrollmentToken(t *testing.T, target work.ID) server.TokenMetadata {
	t.Helper()
	_, err := s.admin.Exec(s.ctx, "UPDATE codename.users SET last_totp_step=NULL WHERE id=$1", s.subject)
	require(t, err)
	credential := filepath.Join(t.TempDir(), "token")
	var stdout, stderr bytes.Buffer
	totp := s.code(time.Now().Unix() / 30)
	args := []string{"token", "create", "--kind", "enrollment", "--org-id", s.orgID().String(), "--target-kind", "Server",
		"--target-id", target.String(), "--roles", "workload", "--ttl", "2m", "--totp-stdin", "--credential-file", credential, "-o", "json"}
	options := s.cliOptions(s.token, strings.NewReader(totp+"\n"), &stdout, &stderr)
	if exit := cli.Run(s.ctx, args, options); exit != 0 {
		t.Fatalf("등록 토큰 CLI 종료 %d: %s", exit, stdout.String())
	}
	raw, err := os.ReadFile(credential)
	require(t, err)
	defer clear(raw)
	info, err := os.Stat(credential)
	require(t, err)
	value := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(value, "cdn_et_") || info.Mode().Perm() != 0o600 ||
		strings.Contains(stdout.String()+stderr.String(), value) || strings.Contains(stdout.String()+stderr.String(), totp) {
		t.Fatal("등록 값 출력 또는 자격 파일 권한이 계약과 다름")
	}
	var result server.TokenIssued
	require(t, json.Unmarshal(stdout.Bytes(), &result))
	return result.Metadata
}

func (s *surfaces) checkEnrollmentRow(t *testing.T, md server.TokenMetadata, target work.ID, seconds int) {
	t.Helper()
	var got struct {
		target, roles string
		ttl           int
		indexed       bool
	}
	require(t, s.admin.QueryRow(s.ctx, `
SELECT e.target_id::text,e.requested_roles::text,EXTRACT(EPOCH FROM e.expires_at-e.issued_at)::int,
    EXISTS (SELECT FROM codename.enrollment_token_index i WHERE (i.org_id,i.enrollment_id,i.token_mac)=(e.org_id,e.id,e.token_mac))
FROM codename.enrollments e WHERE (e.org_id,e.id)=($1,$2)`, s.orgID(), work.ID(md.Uid)).
		Scan(&got.target, &got.roles, &got.ttl, &got.indexed))
	if md.Kind != "enrollment" || got.target != target.String() || got.roles != "{workload}" || got.ttl != seconds || !got.indexed {
		t.Fatalf("등록 토큰 범위 또는 TTL: %+v", got)
	}
}

func (s *surfaces) enrollmentAudits(t *testing.T) [2]int {
	t.Helper()
	var counts [2]int
	require(t, s.admin.QueryRow(s.ctx, `
SELECT count(*) FILTER (WHERE action='createToken'),count(*) FILTER (WHERE action='revokeToken')
FROM codename.audit_events WHERE org_id=$1 AND result='allowed'`, s.orgID()).Scan(&counts[0], &counts[1]))
	return counts
}

func (s *surfaces) setEnrollmentConsumed(t *testing.T, signerDSN string, token work.ID) error {
	t.Helper()
	conn := connect(t, s.ctx, signerDSN)
	execute(t, s.ctx, conn, "SET ROLE codename_signer")
	_, err := conn.Exec(s.ctx, "SELECT set_config('app.org_id',$1,false)", s.orgID().String())
	require(t, err)
	tag, err := conn.Exec(s.ctx, "UPDATE codename.enrollments SET consumed_at=clock_timestamp() WHERE org_id=$1 AND id=$2", s.orgID(), token)
	if err == nil && tag.RowsAffected() != 1 {
		t.Fatal("signer 권한으로 같은 조직 등록 행을 갱신하지 못함")
	}
	return err
}

func (s *surfaces) useEnrollmentOnce(t *testing.T, signerDSN string, token work.ID) {
	t.Helper()
	require(t, s.setEnrollmentConsumed(t, signerDSN, token))
	s.rejectEnrollmentReuse(t, signerDSN, token)
}

func (s *surfaces) rejectEnrollmentReuse(t *testing.T, signerDSN string, token work.ID) {
	t.Helper()
	err, ok := s.setEnrollmentConsumed(t, signerDSN, token).(*pgconn.PgError)
	if !ok || err.Code != "23514" {
		t.Fatalf("등록 토큰 소비 거부 = %v", err)
	}
}
