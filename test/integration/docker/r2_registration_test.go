//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/jackc/pgx/v5"
)

const (
	r2Approver     = "00000000-0000-4000-8000-0000000000a1"
	r2HumanSession = "00000000-0000-4000-8000-0000000000df"
)

func TestR2RegistrationProcesses(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	f := r2Setup(t, t.Context(), buildR2(t), work.Digest{1})
	f.startRoles()
	t.Run("EnrollmentPoll", func(t *testing.T) {
		fixture := *f
		fixture.t = t
		fixture.assertRegistrationPoll()
	})
}

func (f *r2Fixture) certificate() tls.Certificate {
	f.t.Helper()
	return must(tls.LoadX509KeyPair(filepath.Join(f.root, "node.pem"), filepath.Join(f.root, "node.key")))
}

func (f *r2Fixture) expireCertificate() {
	f.t.Helper()
	f.replaceCertificate(-2*time.Hour, -time.Minute)
}

func (f *r2Fixture) replaceCertificate(issued, expires time.Duration) {
	f.t.Helper()
	f.replacePeerCertificate(f.seededPeer(), issued, expires)
}

// replacePeerCertificate reissues the node's certificate for another validity window, in its file and as the agent's
// certificate at its enrollment generation.
func (f *r2Fixture) replacePeerCertificate(peer r2Peer, issued, expires time.Duration) {
	f.t.Helper()
	leaf, chain := f.issuePeerCertificate(peer, issued, expires)
	f.sql(`UPDATE agent_certificates SET serial=$2,certificate_chain_der=$3,issued_at=$4,expires_at=$5,activated_at=$4
WHERE agent_id=$1 AND enrollment_generation=$6`, peer.agent, leaf.SerialNumber.Bytes(), chain, leaf.NotBefore, leaf.NotAfter,
		peer.enrollment)
}

// renewPeerCertificate gives the node a renewed certificate for another validity window, in its file and as the agent's
// newest activated certificate at its enrollment generation. The certificates it held stay, as a renewal leaves them.
func (f *r2Fixture) renewPeerCertificate(peer r2Peer, issued, expires time.Duration) {
	f.t.Helper()
	leaf, chain := f.issuePeerCertificate(peer, issued, expires)
	f.sql(`INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,
    issued_at,expires_at,activated_at)
VALUES ($1,$2,$3,1,$4,$5,$6,$7,statement_timestamp())`, r2Org, peer.agent, leaf.SerialNumber.Bytes(), peer.enrollment, chain,
		leaf.NotBefore, leaf.NotAfter)
}

// issuePeerCertificate issues the node a certificate for its key with the test authority and writes it to its file.
func (f *r2Fixture) issuePeerCertificate(peer r2Peer, issued, expires time.Duration) (*x509.Certificate, []byte) {
	f.t.Helper()
	current := must(tls.LoadX509KeyPair(peer.certificate, peer.key))
	now := time.Now().UTC().Truncate(time.Second)
	seed := must(os.ReadFile(filepath.Join(f.root, "private", "node-ca.seed")))
	ca := must(pki.New(current.Certificate[1], ed25519.NewKeyFromSeed(seed)))
	target := peer.target
	if target == (work.ID{}) {
		target = r2ID(r2Target)
	}
	cert, _, err := ca.Issue(ports.PeerIdentity{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
		AgentID: r2ID(peer.agent), TargetID: target}, work.Generation(peer.enrollment), 1,
		[32]byte(current.Leaf.PublicKey.(ed25519.PublicKey)), now.Add(issued), now.Add(expires))
	check(f.t, err)
	leaf := must(x509.ParseCertificates(cert.ChainDER))[0]
	check(f.t, os.WriteFile(peer.certificate, append(r2PEM("CERTIFICATE", leaf.Raw), r2PEM("CERTIFICATE", current.Certificate[1])...), 0o600))
	return leaf, cert.ChainDER
}

// r2Peer is a node that the test speaks for: its agent, certificate and key files, journal and enrollment generation.
type r2Peer struct {
	agent, certificate, key, journal string
	enrollment                       uint64
	target                           work.ID
}

func (f *r2Fixture) seededPeer() r2Peer {
	return r2Peer{agent: r2Agent, certificate: filepath.Join(f.root, "node.pem"), key: filepath.Join(f.root, "node.key"),
		journal: filepath.Join(f.root, "journal.db"), enrollment: 2}
}

func (f *r2Fixture) identity() trust.Identity {
	f.t.Helper()
	leaf := f.certificate().Leaf
	var seal []byte
	f.query("SELECT key_id::bytea FROM agent_sealing_keys WHERE agent_id=$1 AND retired_at IS NULL", &seal, r2Agent)
	return trust.Identity{
		Target:  trust.Target{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org), TargetID: r2ID(r2Target), Kind: trust.Server},
		AgentID: r2ID(r2Agent), EnrollmentGeneration: 2, TrustGeneration: 1,
		Roles: []work.AgentRole{work.RoleWorkload}, SealingKeyID: work.Digest(seal),
		PublicKey: [32]byte(f.nodeKey.Public().(ed25519.PublicKey)),
		Current:   trust.Certificate{Fingerprint: sha256.Sum256(leaf.Raw)},
	}
}

func (f *r2Fixture) apiEvidence(operation func(*pgx.Conn)) {
	f.t.Helper()
	conn := must(pgx.Connect(f.ctx, f.dsns["api"]))
	defer func() { check(f.t, conn.Close(f.ctx)) }()
	_, err := conn.Exec(f.ctx, "SET ROLE codename_api; SET search_path=codename,pg_catalog")
	check(f.t, err)
	_, err = conn.Exec(f.ctx, `SELECT set_config('app.org_id',$1,false),set_config('app.installation_id',$2,false),
    set_config('app.subject_id',$3,false),set_config('app.session_id',$4,false)`, r2Org, r2Installation, r2Approver, r2HumanSession)
	check(f.t, err)
	operation(conn)
}

func (f *r2Fixture) seedMFA(conn *pgx.Conn, action string, digest work.Digest) (work.ID, time.Time) {
	f.t.Helper()
	challenge := must((id.Random{}).New())
	at := time.Now().UTC().Truncate(time.Microsecond)
	_, err := conn.Exec(f.ctx, `
INSERT INTO step_up_challenges (id,session_id,operation_id,request_digest,challenge_expires_at,verified_at,proof_mac,proof_expires_at)
VALUES ($1,$2,'bound-intent',$3,$4,$5,sha256($1::uuid::text::bytea),$4)`, challenge.String(), r2HumanSession, digest[:], at.Add(time.Minute), at)
	check(f.t, err)
	_, err = conn.Exec(f.ctx, `INSERT INTO mfa_consumptions (challenge_id,session_id,consumed_at,action,action_intent_digest) VALUES ($1,$2,$3,$4,$5)`,
		challenge.String(), r2HumanSession, at, action, digest[:])
	check(f.t, err)
	return challenge, at
}

// approveReplacement records an approval the way the api role does, with the MFA consumption bound to intent. A return
// approval names the agent's return request, which the same proof approves, and lives as long as that request.
func (f *r2Fixture) approveReplacement(slot work.ID, purpose string, node trust.Identity, newKey, csr, intent work.Digest, request work.ID) {
	f.t.Helper()
	f.apiEvidence(func(conn *pgx.Conn) {
		action := "approveApproval"
		var csrEvidence []byte
		var enrollment *string
		if purpose == "return" {
			action, csrEvidence, enrollment = "approveEnrollment", csr[:], new(request.String())
		}
		mfa, at := f.seedMFA(conn, action, intent)
		expires := at.Add(time.Minute)
		if enrollment != nil {
			f.approveRequest(conn, request, csr, mfa, at)
			check(f.t, conn.QueryRow(f.ctx, "SELECT expires_at FROM enrollments WHERE org_id=$1 AND id=$2", r2Org, request.String()).Scan(&expires))
		}
		_, err := conn.Exec(f.ctx, `
INSERT INTO agent_replacement_approvals (org_id,id,agent_id,purpose,enrollment_generation,trust_generation,
    previous_certificate,previous_key_id,new_key_id,csr_digest,intent_digest,approver_id,approver_session_id,mfa_challenge_id,expires_at,
    enrollment_id)
VALUES ($1,$2,$3,$4,2,1,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			r2Org, slot.String(), r2Agent, purpose, node.Current.Fingerprint[:], node.SealingKeyID[:],
			newKey[:], csrEvidence, intent[:], r2Approver, r2HumanSession, mfa.String(), expires, enrollment)
		check(f.t, err)
	})
}

func (f *r2Fixture) assertReplacement(slot work.ID, generation uint64, seal work.Digest) {
	f.t.Helper()
	var complete bool
	f.query(`SELECT EXISTS (
 SELECT FROM agent_sealing_keys sk
 JOIN agent_return_challenges ch ON (ch.org_id,ch.agent_id,ch.completed_key_id)=(sk.org_id,sk.agent_id,sk.key_id)
 JOIN agent_replacement_approvals ap ON (ap.org_id,ap.id)=(ch.org_id,ch.approval_id)
 WHERE ap.id=$1 AND sk.agent_id=ap.agent_id AND sk.enrollment_generation=$2 AND sk.key_id=$3 AND sk.retired_at IS NULL
 AND ch.consumed_at IS NOT NULL AND ap.consumed_at IS NOT NULL
)`, &complete, slot.String(), generation, seal[:])
	if !complete {
		f.t.Fatal("replacement result and consumed approval differ")
	}
}

func (f *r2Fixture) assertSealRotation() {
	f.t.Helper()
	node := f.identity()
	key := must(ecdh.X25519().GenerateKey(rand.Reader))
	digest := sha256.Sum256(key.PublicKey().Bytes())
	slot := must((id.Random{}).New())
	f.approveReplacement(slot, "rotate", node, digest, work.Digest{}, trust.RotationIntent(slot, node, digest).Digest, work.ID{})
	ctx, cancel := context.WithTimeout(f.ctx, 12*time.Second)
	defer cancel()
	wire, _, _ := f.authenticatedStream(ctx)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	check(f.t, wire.Send(new(agentwire.SealingKeyRotationRequest)))
	challenge, ok := must(wire.Receive()).(*agentwire.SealingKeyChallenge)
	if !ok {
		f.t.Fatal("expected an authorized rotation challenge")
	}
	proof := r2SealProof(f.nodeKey, key, challenge, workcodec.SealBinding{
		Mode: workcodec.SealRotate, InstallationID: node.InstallationID, OrganizationID: node.OrganizationID,
		TargetID: node.TargetID, AgentID: node.AgentID, EnrollmentGeneration: 2, TrustGeneration: 1,
	})
	message := &agentwire.SealingKeyRotation{SealingChallengeId: challenge.ChallengeId, DeliveryKeyId: digest[:],
		DeliveryPublicKey: key.PublicKey().Bytes(), DeliveryIdentitySignature: proof.signature, DeliveryKeyProof: proof.possession}
	for range 2 {
		check(f.t, wire.Send(message))
		result, ok := must(wire.Receive()).(*agentwire.SealingKeyRotationResult)
		if !ok || result.EnrollmentGeneration != 2 || !bytes.Equal(result.DeliveryKeyId, digest[:]) {
			f.t.Fatal("rotation did not return the same approved key")
		}
	}
	f.assertReplacement(slot, 2, digest)
	f.t.Log("실제 7443 교체 승인과 challenge 소비 1건, 같은 요청 재시도는 같은 봉인 키 ID 반환")
}

func (f *r2Fixture) authenticatedStream(ctx context.Context) (agentwire.Stream, *agentwire.HelloResult, workcodec.JournalHead) {
	f.t.Helper()
	return f.authenticatedPeerStream(ctx, f.seededPeer())
}

// authenticatedPeerStream opens a session of the node and proves its journal, as the agent does after Hello.
func (f *r2Fixture) authenticatedPeerStream(ctx context.Context, peer r2Peer) (agentwire.Stream, *agentwire.HelloResult, workcodec.JournalHead) {
	f.t.Helper()
	return f.authenticatedPeerStreamAt(ctx, peer, f.gateway)
}

func (f *r2Fixture) authenticatedPeerStreamAt(ctx context.Context, peer r2Peer, address string) (agentwire.Stream, *agentwire.HelloResult, workcodec.JournalHead) {
	f.t.Helper()
	wire, head := f.openPeerHelloAt(ctx, peer, address)
	cp, ok := must(wire.Receive()).(*agentwire.HelloResult)
	if !ok {
		f.t.Fatal("expected signer checkpoint")
	}
	f.sendPeerJournalProof(wire, peer, cp, head)
	return wire, cp, head
}

func (f *r2Fixture) sendPeerJournalProof(wire agentwire.Stream, peer r2Peer, cp *agentwire.HelloResult, head workcodec.JournalHead) {
	f.t.Helper()
	key := must(tls.LoadX509KeyPair(peer.certificate, peer.key)).PrivateKey.(ed25519.PrivateKey)
	digest := sha256.Sum256(key.Public().(ed25519.PublicKey))
	proof := &agentwire.JournalProof{JournalInstance: head.Instance, JournalDigest: head.Digest[:], SessionChallenge: cp.SessionChallenge,
		ReportProof: &agentwire.ReportProof{AgentId: peer.agent, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
			JournalCounter: head.Counter, KeyId: hex.EncodeToString(digest[:])}}
	proof.ReportProof.Signature = ed25519.Sign(key, must(agentwire.SigningInput(proof)))
	check(f.t, wire.Send(proof))
}

func (f *r2Fixture) openHello(ctx context.Context) agentwire.Stream {
	f.t.Helper()
	wire, _ := f.openHelloWithHead(ctx)
	return wire
}

func (f *r2Fixture) openHelloWithHead(ctx context.Context) (agentwire.Stream, workcodec.JournalHead) {
	f.t.Helper()
	return f.openPeerHello(ctx, f.seededPeer())
}

func (f *r2Fixture) openPeerHello(ctx context.Context, peer r2Peer) (agentwire.Stream, workcodec.JournalHead) {
	f.t.Helper()
	return f.openPeerHelloAt(ctx, peer, f.gateway)
}

func (f *r2Fixture) openPeerHelloAt(ctx context.Context, peer r2Peer, address string) (agentwire.Stream, workcodec.JournalHead) {
	f.t.Helper()
	j := must(journal.Open(ctx, peer.journal, peer.agent))
	head := must(j.Snapshot(ctx))
	check(f.t, j.Close())
	cert := must(tls.LoadX509KeyPair(peer.certificate, peer.key))
	root := must(x509.ParseCertificate(cert.Certificate[1]))
	pipe := must(agentwire.NewClient("https://"+address, root, f.caDigest, cert))
	f.t.Cleanup(pipe.CloseIdleConnections)
	wire := pipe.Open(ctx)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	hello := &agentwire.Hello{InstallationId: r2Installation, OrgId: r2Org, AgentId: peer.agent, TargetId: r2Target,
		TargetKind: agentwire.ServerTarget, Roles: []agentwire.AgentRole{agentwire.WorkloadRole}, AgentVersion: "0.1.0",
		TrustGeneration: 1, EnrollmentGeneration: peer.enrollment, ClientNonce: nonce, JournalInstance: head.Instance, JournalDigest: head.Digest[:],
		ProtocolVersion: 1, MinProtocolVersion: 1, JournalSchemaVersion: 1, Capabilities: agentwire.DockerCompatibility().Capabilities}
	check(f.t, wire.Send(hello))
	return wire, head
}

type r2Possession struct{ signature, possession []byte }

func r2SealProof(signing ed25519.PrivateKey, key *ecdh.PrivateKey, challenge *agentwire.SealingKeyChallenge, binding workcodec.SealBinding) r2Possession {
	binding.DeliveryPublicKey = [32]byte(key.PublicKey().Bytes())
	binding.DeliveryKeyID = sha256.Sum256(binding.DeliveryPublicKey[:])
	binding.IdentityKeyDigest = sha256.Sum256(signing.Public().(ed25519.PublicKey))
	binding.Challenge = workcodec.SealChallenge{ID: r2ID(challenge.ChallengeId), Nonce: [32]byte(challenge.Nonce),
		ExpiresAt: challenge.ExpiresAt.AsTime(), EphemeralPublicKey: [32]byte(challenge.EphemeralPublicKey)}
	body := must(workcodec.SealBindingSigningInput(binding))
	ephemeral := must(ecdh.X25519().NewPublicKey(challenge.EphemeralPublicKey))
	material := must(hkdf.Key(sha256.New, must(key.ECDH(ephemeral)), challenge.Nonce, "codename.agent.v1/sealing-key-pop/1", 32))
	hash := sha256.Sum256(body)
	pop := hmac.New(sha256.New, material)
	_, _ = pop.Write(hash[:])
	return r2Possession{signature: ed25519.Sign(signing, body), possession: pop.Sum(nil)}
}

func (f *r2Fixture) assertRegistrationPoll() {
	f.t.Helper()
	rootPEM := must(os.ReadFile(filepath.Join(f.root, "ca.pem")))
	block, _ := pem.Decode(rootPEM)
	root := must(x509.ParseCertificate(block.Bytes))
	intake := must(agentwire.NewEnrollmentClient("https://"+f.enrollment, root, f.caDigest))
	defer intake.CloseIdleConnections()
	registration, scope, token := f.mintEnrollmentToken()
	defer clear(token)
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	check(f.t, err)
	csr := must(x509.CreateCertificateRequest(rand.Reader, new(x509.CertificateRequest), identity))
	challenge := f.enrollChallenge(intake, token, csr)
	seal := must(ecdh.X25519().GenerateKey(rand.Reader))
	sealID := sha256.Sum256(seal.PublicKey().Bytes())
	proof := r2SealProof(identity, seal, challenge, workcodec.SealBinding{
		Mode: workcodec.SealEnroll, InstallationID: scope.InstallationID, OrganizationID: scope.OrganizationID,
		TargetID: scope.TargetID, TrustGeneration: 1, TokenDigest: sha256.Sum256(token),
	})
	receipt := must(intake.Enroll(f.ctx, &agentwire.EnrollRequest{Input: &agentwire.EnrollRequestEnrollment{Enrollment: &agentwire.EnrollmentRequest{
		EnrollmentToken: token, InstallationId: r2Installation, OrgId: r2Org, TargetId: r2Target, TargetKind: agentwire.ServerTarget,
		Roles: []agentwire.AgentRole{agentwire.WorkloadRole}, TrustGeneration: 1, CsrDer: csr, DeliveryPublicKey: seal.PublicKey().Bytes(),
		DeliveryKeyId: sealID[:], DeliveryKeyProof: proof.possession, DeliveryIdentitySignature: proof.signature, SealingChallengeId: challenge.ChallengeId,
	}}})).GetResult()
	if receipt.State != agentwire.EnrollmentPending || receipt.EnrollmentId != registration.String() {
		f.t.Fatal("registration did not persist the verified CSR")
	}
	poll := &agentwire.EnrollmentPoll{EnrollmentId: receipt.EnrollmentId, Challenge: receipt.PollChallenge}
	poll.Proof = ed25519.Sign(identity, must(agentwire.SigningInput(poll)))
	request := &agentwire.EnrollRequest{Input: &agentwire.EnrollRequestPoll{Poll: poll}}
	pending := must(intake.Enroll(f.ctx, request)).GetResult()
	if pending.State != agentwire.EnrollmentPending || !bytes.Equal(receipt.PollChallenge, pending.PollChallenge) {
		f.t.Fatal("enrollment challenge changed between authenticated polls")
	}
	f.approveEnrollment(registration, scope, sha256.Sum256(csr))
	poll.Proof[0] ^= 1
	if _, err := intake.Enroll(f.ctx, request); err == nil {
		f.t.Fatal("unsigned polling request issued enrollment")
	}
	poll.Proof[0] ^= 1
	issued := must(intake.Enroll(f.ctx, request)).GetResult()
	again := must(intake.Enroll(f.ctx, request)).GetResult()
	if issued.State != agentwire.EnrollmentIssued || len(issued.CertificateChainDer) != 2 ||
		!bytes.Equal(issued.CertificateChainDer[0], again.CertificateChainDer[0]) || !bytes.Equal(receipt.PollChallenge, again.PollChallenge) {
		f.t.Fatal("enrollment poll did not reclaim the existing result")
	}
	f.t.Log("실제 7444 등록 및 조회, 고정 challenge, 변조 증명 거부, 승인 뒤 동일 인증서 재조회")
}

func (f *r2Fixture) enrollChallenge(c *agentwire.EnrollmentClient, token, csr []byte) *agentwire.SealingKeyChallenge {
	f.t.Helper()
	return must(c.Enroll(f.ctx, &agentwire.EnrollRequest{Input: &agentwire.EnrollRequestChallenge{SealingKeyBegin: &agentwire.EnrollmentChallengeRequest{
		EnrollmentToken: token, InstallationId: r2Installation, OrgId: r2Org, TargetId: r2Target, CsrDer: csr,
	}}})).GetSealingKeyChallenge()
}

func (f *r2Fixture) approveEnrollment(registration work.ID, scope trust.EnrollmentScope, csr work.Digest) {
	f.t.Helper()
	f.writeEnrollmentApproval(registration, csr, trust.EnrollmentApprovalDigest(registration, scope.OrganizationID, csr, work.ID{}))
}

// writeEnrollmentApproval records an approval the way the api role does, with the MFA consumption bound to intent.
func (f *r2Fixture) writeEnrollmentApproval(registration work.ID, csr, intent work.Digest) {
	f.t.Helper()
	f.apiEvidence(func(conn *pgx.Conn) {
		mfa, at := f.seedMFA(conn, "approveEnrollment", intent)
		f.approveRequest(conn, registration, csr, mfa, at)
	})
}

// approveRequest records the decision on an enrollment that the consumed proof mfa approved.
func (f *r2Fixture) approveRequest(conn *pgx.Conn, registration work.ID, csr work.Digest, mfa work.ID, at time.Time) {
	f.t.Helper()
	_, err := conn.Exec(f.ctx, `
INSERT INTO enrollment_decisions (org_id,enrollment_id,approver_id,mfa_at,mfa_challenge_id,csr_fingerprint)
VALUES ($1,$2,$3,$4,$5,$6)`, r2Org, registration.String(), r2Approver, at, mfa.String(), csr[:])
	check(f.t, err)
	_, err = conn.Exec(f.ctx, "UPDATE enrollments SET phase='Approved',request_approved_at=$3,request_approved_by=$4 WHERE org_id=$1 AND id=$2",
		r2Org, registration.String(), at, r2Approver)
	check(f.t, err)
}

func TestR2SignerEnrollmentIndex(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	f := r2Setup(t, t.Context(), t.TempDir(), work.Digest{1})
	first := must((id.Random{}).New())
	second := must((id.Random{}).New())
	expires := time.Now().Add(time.Minute)
	f.seedEnrollmentToken(first, work.Digest{1}, expires)
	f.seedEnrollmentToken(second, work.Digest{2}, expires)
	f.assertSignerEnrollmentIndex(first, second, work.Digest{1})
}

func (f *r2Fixture) seedEnrollmentToken(registration work.ID, mac work.Digest, expires time.Time) {
	f.t.Helper()
	f.apiEvidence(func(conn *pgx.Conn) {
		_, err := conn.Exec(f.ctx, `
INSERT INTO enrollments (org_id,id,target_id,requested_roles,token_mac,trust_generation,expires_at,phase)
VALUES ($1,$2,$3,ARRAY['workload']::agent_role[],$4,1,$5,'Pending')`, r2Org, registration.String(), r2Target, mac[:], expires)
		check(f.t, err)
		_, err = conn.Exec(f.ctx, `SELECT set_config('app.lookup_mac',$1::bytea::text,false)`, mac[:])
		check(f.t, err)
		_, err = conn.Exec(f.ctx, `INSERT INTO enrollment_token_index (token_mac,org_id,enrollment_id) VALUES ($1,$2,$3)`,
			mac[:], r2Org, registration.String())
		check(f.t, err)
	})
}

func (f *r2Fixture) assertSignerEnrollmentIndex(id, other work.ID, mac work.Digest) {
	f.t.Helper()
	conn := must(pgx.Connect(f.ctx, f.dsns["signer"]))
	defer func() { check(f.t, conn.Close(f.ctx)) }()
	_, err := conn.Exec(f.ctx, "SET ROLE codename_signer")
	check(f.t, err)
	count := func(label string, expected int) {
		f.t.Helper()
		var visible int
		check(f.t, conn.QueryRow(f.ctx, "SELECT count(*) FROM codename.enrollment_token_index").Scan(&visible))
		if visible != expected {
			f.t.Fatalf("%s: signer sees %d rows, want %d", label, visible, expected)
		}
	}
	count("no lookup setting", 0)
	_, err = conn.Exec(f.ctx, "SELECT set_config('app.lookup_mac',$1::bytea::text,false)", mac[:])
	check(f.t, err)
	count("MAC setting without enrollment ID", 0)
	_, err = conn.Exec(f.ctx, "SELECT set_config('app.lookup_enrollment',$1::uuid::text,false)", id.String())
	check(f.t, err)
	count("enrollment ID without organization", 0)
	_, err = conn.Exec(f.ctx, "SELECT set_config('app.org_id',$1::uuid::text,false)", r2Org)
	check(f.t, err)
	count("requested organization and enrollment ID", 1)
	var actual string
	check(f.t, conn.QueryRow(f.ctx, "SELECT enrollment_id::text FROM codename.enrollment_token_index").Scan(&actual))
	if actual != id.String() {
		f.t.Fatalf("signer read enrollment %s, want %s", actual, id)
	}
	var visible int
	check(f.t, conn.QueryRow(f.ctx, "SELECT count(*) FROM codename.enrollment_token_index WHERE enrollment_id=$1", other.String()).Scan(&visible))
	if visible != 0 {
		f.t.Fatalf("signer sees %d rows for a different enrollment ID", visible)
	}
}
