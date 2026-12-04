//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	r2OtherOrg     = "00000000-0000-4000-8000-00000000000b"
	r2ApproverName = "r2-approver"
	r2TOTPPeriod   = 30
)

// TestR2EnrollmentApprovalOverREST approves a waiting node through the management API of the shipped api role and lets
// the shipped signer issue the certificate that the shipped agent receives, with nothing seeded between the request
// and the certificate. The step-up binds trust.EnrollmentApprovalDigest: proofs made for another enrollment, CSR,
// incident or organization are not consumed, and an approval whose consumed intent names another CSR gets no
// certificate from the signer.
func TestR2EnrollmentApprovalOverREST(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	f := r2Setup(t, t.Context(), buildR2(t), work.Digest{1})
	f.startRoles()
	human := f.restApprover(5)
	org, other := r2ID(r2Org), r2ID(r2OtherOrg)

	node := f.enrollingNode("rest")
	registration, _, token := f.mintEnrollmentToken()
	run := node.enroll(token)
	run.waitFor("is waiting for approval")
	csr := run.fingerprint()

	// The api role alone can write an approval row and an MFA consumption. The signer recomputes the intent from the
	// enrollment row, so a consumption bound to another CSR leaves this node waiting while the REST cases run.
	forged := f.enrollingNode("forged")
	forgedRegistration, _, forgedToken := f.mintEnrollmentToken()
	waiting := forged.enroll(forgedToken)
	waiting.waitFor("is waiting for approval")
	forgedCSR := waiting.fingerprint()
	f.writeEnrollmentApproval(forgedRegistration, forgedCSR, trust.EnrollmentApprovalDigest(forgedRegistration, org, csr, work.ID{}))
	forgedAt := time.Now()

	generation := human.generation(registration)
	for _, refused := range []struct {
		name, org string
		intent    work.Digest
	}{
		{"another enrollment", r2Org, trust.EnrollmentApprovalDigest(forgedRegistration, org, csr, work.ID{})},
		{"another CSR", r2Org, trust.EnrollmentApprovalDigest(registration, org, forgedCSR, work.ID{})},
		{"another incident", r2Org, trust.EnrollmentApprovalDigest(registration, org, csr, forgedRegistration)},
		{"another organization", r2OtherOrg, trust.EnrollmentApprovalDigest(registration, other, csr, work.ID{})},
	} {
		session, proof := human.stepUp(refused.org, registration, refused.intent)
		if status, code := human.approve(session, proof, registration, csr, generation, work.ID{}); status != http.StatusForbidden || code != "E-AUTH-003" {
			t.Fatalf("%s: approval returned %d %s", refused.name, status, code)
		}
		human.assertUnapproved(registration, work.ID{})
	}
	t.Log("다른 등록·CSR·사건·조직으로 결속한 step-up 증명은 소비되지 않음: 403 E-AUTH-003, 승인 행·MFA 소비 0")

	intent := trust.EnrollmentApprovalDigest(registration, org, csr, work.ID{})
	session, proof := human.stepUp(r2Org, registration, intent)
	if status, code := human.approve(session, proof, registration, csr, generation, work.ID{}); status != http.StatusOK {
		t.Fatalf("approval returned %d %s", status, code)
	}
	if code := run.exit(); code != 0 || !strings.Contains(run.output(), "enrolled as agent "+registration.String()) {
		t.Fatalf("approved enrollment: exit %d: %s", code, run.output())
	}
	node.assertEnrolled(registration)
	var consumed []byte
	f.query(`SELECT m.action_intent_digest::bytea FROM enrollment_decisions d
JOIN mfa_consumptions m ON (m.challenge_id,m.session_id)=(d.mfa_challenge_id,d.approver_session_id)
WHERE d.enrollment_id=$1 AND m.action='approveEnrollment'`, &consumed, registration.String())
	if !bytes.Equal(consumed, intent[:]) {
		t.Fatalf("consumed intent %x, want %x", consumed, intent)
	}
	t.Log("출시 api REST 승인(step-up 의도 = EnrollmentApprovalDigest) -> 출시 signer 발급 -> codename-agent enroll 인증서 수령, 시드 없음")

	// Give the forged approval at least two enrollment polls before it is judged.
	if wait := time.Until(forgedAt.Add(25 * time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	select {
	case <-waiting.done:
		t.Fatalf("an approval bound to another CSR ended the enrollment: %s", waiting.output())
	default:
	}
	forged.assertNotEnrolled()
	var issued int
	f.query("SELECT (SELECT count(*) FROM agents WHERE id=$1)+(SELECT count(*) FROM agent_certificates WHERE agent_id=$1)", &issued,
		forgedRegistration.String())
	if issued != 0 {
		t.Fatalf("the signer issued %d agent rows and certificates for an intent bound to another CSR", issued)
	}
	if code := waiting.interrupt(); code != 2 {
		t.Fatalf("interrupted forged enrollment: exit %d: %s", code, waiting.output())
	}
	t.Log("다른 CSR의 의도로 소비된 MFA를 단 승인 행: signer가 행 값으로 재계산해 거부, 에이전트·인증서 0건")
}

type r2Clock struct{ now time.Time }

func (c *r2Clock) Now() time.Time { return c.now }

// r2RESTApprover is an organization administrator of the shipped api role who answers step-ups with TOTP.
type r2RESTApprover struct {
	f *r2Fixture
	// ctx carries a request ID, which the identity service writes into its installation audit.
	ctx      context.Context
	auth     *identity.Service
	clock    *r2Clock
	subject  work.ID
	password secretvalue.Value
	totp     []byte
	// last is the last TOTP step the server accepted; a step is accepted only once.
	last int64
	// approved counts the approvals that consumed a proof.
	approved int
	sessions []string
	client   *http.Client
}

// restApprover runs first-admin setup through the identity service with the api role's key, as the installer does, and
// signs in once per later step-up: a challenge and its verification count twice against a session's attempt budget.
// Setup and sign-in happen on a clock a few minutes back so their TOTP steps precede the ones the api role checks.
func (f *r2Fixture) restApprover(sessions int) *r2RESTApprover {
	f.t.Helper()
	f.roleLogin("recovery")
	installation := r2ID(r2Installation)
	key := secretvalue.New(bytes.Clone(f.identityKey[:]))
	defer key.Destroy()
	api := must(postgres.Open(f.ctx, f.dsns["api"], postgres.API, 2))
	f.t.Cleanup(api.Close)
	recovery := must(postgres.Open(f.ctx, f.dsns["recovery"], postgres.Recovery, 2))
	f.t.Cleanup(recovery.Close)
	a := &r2RESTApprover{f: f, ctx: ports.WithRequestID(f.ctx, ports.RequestID(must((id.Random{}).New()))),
		clock: &r2Clock{now: time.Now().Add(-5 * time.Minute)}, client: &http.Client{Timeout: 10 * time.Second}}
	a.auth = must(identity.New(must(postgres.NewIdentityStore(api, installation, key)), a.clock, id.Random{}, installation, key))
	issuer := must(identity.New(must(postgres.NewIdentityStore(recovery, installation, key)), a.clock, id.Random{}, installation, key))
	// The fixture starts from a bootstrapped installation with a seeded owner organization. First-admin setup runs only
	// before both exist, and completing it records them again.
	f.sql("UPDATE installations SET bootstrapped_at=NULL WHERE id=$1", r2Installation)
	f.sql("DELETE FROM installation_owners WHERE installation_id=$1", r2Installation)
	operator := must(model.NewInstallAction(installation, must(model.NewSubject(model.SubjectID(installation), model.SubjectHuman)),
		model.InstallBootstrap))
	setup := must(issuer.IssueBootstrapToken(a.ctx, operator))
	defer setup.Destroy()
	a.password = secretvalue.New([]byte(rand.Text()))
	f.t.Cleanup(a.password.Destroy)
	pending := must(a.auth.BeginBootstrap(a.ctx, operator, setup, a.password, r2ApproverName))
	defer pending.TOTPURI.Destroy()
	check(f.t, pending.TOTPURI.Reveal(func(raw []byte) error {
		uri, err := url.Parse(string(raw))
		if err != nil {
			return err
		}
		a.totp, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uri.Query().Get("secret"))
		return err
	}))
	f.t.Cleanup(func() { clear(a.totp) })
	evidence := a.evidence()
	result := must(a.auth.CompleteBootstrap(a.ctx, operator, setup, pending.ID, evidence))
	evidence.Destroy()
	for _, code := range result.RecoveryCodes {
		code.Destroy()
	}
	a.subject = work.ID(result.Subject)
	f.sql("INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$3,'admin'),($2,$3,'admin')", r2Org, r2OtherOrg, a.subject.String())
	for range sessions {
		a.sessions = append(a.sessions, a.signIn())
	}
	return a
}

func (a *r2RESTApprover) signIn() string {
	a.f.t.Helper()
	login := must(a.auth.BeginLogin(a.ctx, r2ApproverName, a.password))
	defer login.Token.Destroy()
	evidence := a.evidence()
	defer evidence.Destroy()
	issued := must(a.auth.FinishLogin(a.ctx, login.Token, identity.TOTP, evidence))
	defer issued.Token.Destroy()
	var bearer string
	check(a.f.t, issued.Token.Reveal(func(raw []byte) error { bearer = string(raw); return nil }))
	return bearer
}

// evidence answers the in-process identity service at its clock, one TOTP step later each time.
func (a *r2RESTApprover) evidence() secretvalue.Value {
	a.clock.now = a.clock.now.Add(r2TOTPPeriod * time.Second)
	a.last = a.clock.now.Unix() / r2TOTPPeriod
	return secretvalue.New([]byte(r2TOTP(a.totp, a.last)))
}

// code answers the api role. The server accepts the steps around the current one, each once, so the code waits for the
// first unused step the server will take, keeping a few seconds for the challenge and its verification.
func (a *r2RESTApprover) code() string {
	now := time.Now().Unix()
	step := max(a.last+1, now/r2TOTPPeriod-1)
	if (step+2)*r2TOTPPeriod-now < 10 {
		step++
	}
	if wait := time.Until(time.Unix((step-1)*r2TOTPPeriod, 0)); wait > 0 {
		time.Sleep(wait)
	}
	a.last = step
	return r2TOTP(a.totp, step)
}

func r2TOTP(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}

// stepUp asks the api role for an approveEnrollment proof bound to intent, in a fresh session.
func (a *r2RESTApprover) stepUp(org string, enrollment work.ID, intent work.Digest) (string, string) {
	return a.stepUpAction("approveEnrollment", org, enrollment.String(), intent)
}

func (a *r2RESTApprover) stepUpAction(action, org, target string, intent work.Digest) (string, string) {
	return a.stepUpScopedAction(action, org, target, intent, "", "")
}

func (a *r2RESTApprover) stepUpScopedAction(action, org, target string, intent work.Digest, project, environment string) (string, string) {
	a.f.t.Helper()
	if len(a.sessions) == 0 {
		a.f.t.Fatal("no session left for another step-up")
	}
	session := a.sessions[0]
	a.sessions = a.sessions[1:]
	code := a.code()
	var challenge struct {
		ChallengeID string `json:"challengeId"`
	}
	request := map[string]string{"operation": action, "orgRef": org, "requestDigest": "sha256:" + intent.String()}
	if target != "" {
		request["targetRef"] = target
	}
	if project != "" {
		request["projectRef"] = project
	}
	if environment != "" {
		request["environmentRef"] = environment
	}
	a.call(session, http.MethodPost, "/api/v1/auth/step-up/challenge", request, http.StatusOK, &challenge)
	var proof struct {
		Proof string `json:"proof"`
	}
	a.call(session, http.MethodPost, "/api/v1/auth/step-up/verify", map[string]string{"challengeId": challenge.ChallengeID, "totp": code},
		http.StatusOK, &proof)
	return session, proof.Proof
}

func (a *r2RESTApprover) generation(enrollment work.ID) int64 {
	a.f.t.Helper()
	var status struct {
		Phase      string `json:"phase"`
		Generation int64  `json:"generation"`
	}
	a.call(a.sessions[0], http.MethodGet, "/api/v1/organizations/"+r2Org+"/enrollments/"+enrollment.String(), nil, http.StatusOK, &status)
	if status.Phase != "Pending" {
		a.f.t.Fatalf("enrollment %s is %s before approval", enrollment, status.Phase)
	}
	return status.Generation
}

// approve sends the approval request, naming the quarantine incident unless it is zero, and returns its status with the
// problem code, if any.
func (a *r2RESTApprover) approve(session, proof string, enrollment work.ID, csr work.Digest, generation int64, incident work.ID) (int, string) {
	a.f.t.Helper()
	body := map[string]any{"fingerprint": "sha256:" + csr.String(), "baseGeneration": generation}
	if incident != (work.ID{}) {
		body["quarantineIncidentId"] = incident.String()
	}
	status, payload := a.send(session, http.MethodPost, "/api/v1/organizations/"+r2Org+"/enrollments/"+enrollment.String()+"/approve",
		body, map[string]string{"Codename-Step-Up": proof, "Idempotency-Key": rand.Text()})
	var reply struct {
		Code  string `json:"code"`
		Phase string `json:"phase"`
	}
	check(a.f.t, json.Unmarshal(payload, &reply))
	if status == http.StatusOK && reply.Phase != "Approved" {
		a.f.t.Fatalf("approval answered %s", payload)
	}
	if status == http.StatusOK {
		a.approved++
	}
	return status, reply.Code
}

// assertUnapproved finds the enrollment pending for the agent it returns, none for a first enrollment, without a
// decision or a return approval, and without a proof this human consumed beyond the approvals that succeeded.
func (a *r2RESTApprover) assertUnapproved(enrollment, agent work.ID) {
	a.f.t.Helper()
	var returning *string
	if agent != (work.ID{}) {
		returning = new(agent.String())
	}
	var untouched bool
	a.f.query(`SELECT e.phase='Pending' AND e.agent_id IS NOT DISTINCT FROM $3::uuid
    AND NOT EXISTS (SELECT FROM enrollment_decisions d WHERE d.enrollment_id=e.id)
    AND NOT EXISTS (SELECT FROM agent_replacement_approvals ap WHERE ap.enrollment_id=e.id)
    AND (SELECT count(*) FROM mfa_consumptions m JOIN human_sessions s ON s.id=m.session_id WHERE s.user_id=$2)=$4
FROM enrollments e WHERE e.id=$1`, &untouched, enrollment.String(), a.subject.String(), returning, a.approved)
	if !untouched {
		a.f.t.Fatal("a refused approval changed the enrollment or consumed the proof")
	}
}

func (a *r2RESTApprover) call(session, method, path string, body any, status int, out any) {
	a.f.t.Helper()
	got, payload := a.send(session, method, path, body, nil)
	if got != status {
		a.f.t.Fatalf("%s %s returned %d, expected %d: %s", method, path, got, status, payload)
	}
	check(a.f.t, json.Unmarshal(payload, out))
}

func (a *r2RESTApprover) send(session, method, path string, body any, headers map[string]string) (int, []byte) {
	a.f.t.Helper()
	var stream io.Reader
	if body != nil {
		stream = bytes.NewReader(must(json.Marshal(body)))
	}
	req := must(http.NewRequestWithContext(a.f.ctx, method, "http://"+a.f.api+path, stream))
	req.Header.Set("Authorization", "Bearer "+session)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	response := must(a.client.Do(req))
	defer response.Body.Close()
	return response.StatusCode, must(io.ReadAll(io.LimitReader(response.Body, 1<<20)))
}
