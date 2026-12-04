//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/client"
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
	engine := f.roleEngine()
	started := must(engine.ContainerInspect(f.ctx, worker, client.ContainerInspectOptions{})).Container.State.StartedAt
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
	if current := must(engine.ContainerInspect(f.ctx, worker, client.ContainerInspectOptions{})); current.Container.State.StartedAt != started {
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

func TestR2RenewalPreservesPreviousLeaseWhenSignerRejectsCandidate(t *testing.T) {
	f := r2RecoveryFixture(t)
	peer := f.pendingRenewalPeer()
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	previous, old, oldHead := f.authenticatedStream(ctx)
	defer func() { _ = previous.CloseResponse() }()
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))

	candidate, next, nextHead := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 1, false)
	if _, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("signer did not reject the candidate heartbeat: %v", err)
	}
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 2, true)
	check(t, validateRenewalLease(previous, old.SessionId, 2))

	replacement, next, nextHead := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = replacement.CloseResponse() }()
	f.sendRenewalHeartbeat(replacement, next, nextHead.Counter, 1, true)
	check(t, validateRenewalLease(replacement, next.SessionId, 1))
	if _, err := previous.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("previous stream did not close after a valid replacement lease: %v", err)
	}
}

func TestR2RenewalReplaysReceiptBeforeReplacingPreviousLease(t *testing.T) {
	f := r2RecoveryFixture(t)
	peer := f.pendingRenewalPeer()
	f.publish()
	ctx, cancel := context.WithTimeout(f.ctx, 25*time.Second)
	defer cancel()
	previous, old, oldHead := f.authenticatedStream(ctx)
	defer func() { _ = previous.CloseResponse() }()
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))

	envelope := must(receiveAgent[*agentwire.SignedEnvelope](previous))
	receipt := f.unconfirmedReceipt(ctx, peer, envelope)
	candidate, next, nextHead := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalReplay(candidate, next, receipt)
	ack := must(receiveAgent[*agentwire.ReceiptAck](candidate))
	if ack.SessionId != next.SessionId || ack.CommittedReportSequence != nextHead.Counter {
		t.Fatalf("unexpected replay acknowledgment for session %s, sequence %d", ack.SessionId, ack.CommittedReportSequence)
	}
	f.sendRenewalHeartbeat(previous, old, nextHead.Counter, 2, true)
	check(t, validateRenewalLease(previous, old.SessionId, 2))

	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 1, true)
	check(t, validateRenewalLease(candidate, next.SessionId, 1))
	if _, err := previous.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("previous stream did not close after replay and a valid replacement lease: %v", err)
	}
}

func (f *r2Fixture) pendingRenewalPeer() r2Peer {
	f.t.Helper()
	issued := f.leavePendingRenewal()
	peer := f.seededPeer()
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Raw})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.certificate().Certificate[1]})...)
	f.write("candidate.pem", chain, 0o600)
	peer.certificate = filepath.Join(f.root, "candidate.pem")
	return peer
}

func (f *r2Fixture) unconfirmedReceipt(ctx context.Context, peer r2Peer, envelope *agentwire.SignedEnvelope) *agentwire.Receipt {
	f.t.Helper()
	j := must(journal.Open(ctx, peer.journal, peer.agent))
	defer func() { check(f.t, j.Close()) }()
	key := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	receipt, fresh, err := j.Accept(ctx, envelope, hex.EncodeToString(key[:]))
	check(f.t, err)
	if !fresh {
		f.t.Fatal("expected an unconfirmed receipt for fresh work")
	}
	return receipt
}

func (f *r2Fixture) sendRenewalReplay(wire agentwire.Stream, cp *agentwire.HelloResult, receipt *agentwire.Receipt) {
	f.t.Helper()
	key := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	proof := &agentwire.ReportProof{AgentId: r2Agent, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
		KeyId: hex.EncodeToString(key[:])}
	workcodec.SetReceiptProof(receipt, proof)
	proof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(receipt)))
	check(f.t, wire.Send(receipt))
}

func (f *r2Fixture) sendRenewalHeartbeat(wire agentwire.Stream, cp *agentwire.HelloResult, counter, sequence uint64, valid bool) {
	f.t.Helper()
	digest := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	proof := &agentwire.ReportProof{AgentId: r2Agent, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
		KeyId: hex.EncodeToString(digest[:]), ReportSequence: sequence, JournalCounter: counter}
	beat := &agentwire.Heartbeat{SessionId: cp.SessionId, Sequence: sequence, TrustGeneration: cp.TrustGeneration,
		EnrollmentGeneration: cp.EnrollmentGeneration, SentAt: agentwire.Timestamp(time.Now()), Writable: true, ReportProof: proof}
	proof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(beat)))
	if !valid {
		proof.Signature[0] ^= 1
	}
	check(f.t, wire.Send(beat))
}

func validateRenewalLease(wire agentwire.Stream, session string, sequence uint64) error {
	lease, err := receiveAgent[*agentwire.SessionLease](wire)
	if err != nil {
		return err
	}
	if lease.SessionId != session || lease.Sequence != sequence || !time.Now().Before(lease.ExpiresAt.AsTime()) {
		return errors.New("unexpected session lease")
	}
	return nil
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
	f.assertSignerQuarantine(false)
	f.assertQuarantined()
	f.assertSignerQuarantine(true)
	must(f.roleEngine().ContainerRestart(f.ctx, f.roles["gateway"], client.ContainerRestartOptions{}))
	f.waitGateway()
	f.assertQuarantined()
	f.releaseQuarantine()
	f.assertSignerQuarantine(false)
	resumed, _, _ := f.authenticatedStream(f.ctx)
	defer func() { _ = resumed.CloseRequest(); _ = resumed.CloseResponse() }()
	f.assertQuarantined()
	var incidents, active int
	f.query("SELECT count(*) FROM agent_identity_quarantines WHERE agent_id=$1", &incidents, r2Agent)
	f.query("SELECT count(*) FROM agent_identity_quarantines WHERE agent_id=$1 AND released_at IS NULL", &active, r2Agent)
	if incidents != 2 || active != 1 {
		t.Fatalf("quarantine history=%d active=%d", incidents, active)
	}
	f.assertQuarantinePolicies()
}

func (f *r2Fixture) assertQuarantined() {
	f.t.Helper()
	f.assertPeerQuarantined(f.seededPeer())
}

// assertPeerQuarantined opens another session of the node and finds it refused before any frame.
func (f *r2Fixture) assertPeerQuarantined(peer r2Peer) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	wire, _ := f.openPeerHello(ctx, peer)
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	if frame, err := wire.Receive(); err == nil {
		f.t.Fatalf("quarantined node received %T", frame)
	}
}

func (f *r2Fixture) releaseQuarantine() {
	f.t.Helper()
	var rawID string
	f.query("SELECT incident_id::text FROM agent_identity_quarantines WHERE agent_id=$1 AND released_at IS NULL", &rawID, r2Agent)
	actor := must(model.NewSubject(ports.SubjectID(r2ID(r2Approver)), model.SubjectHuman))
	installation := r2ID(r2Installation)
	scope := must(model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: installation, OrganizationID: r2ID(r2Org),
	}))
	store := must(postgres.Open(f.ctx, f.dsns["api"], postgres.API, 1))
	defer store.Close()
	key := secretvalue.New([]byte("fixture identity key for release"))
	defer key.Destroy()
	backend := must(postgres.NewIdentityStore(store, installation, key))
	session := ports.HumanSession{ID: r2ID(r2HumanSession), Subject: actor.ID()}
	ctx := backend.WithSession(ports.WithRequestID(f.ctx, ports.RequestID(must((id.Random{}).New()))), session)
	consumption := quarantineProof{backend: backend, challenge: must((id.Random{}).New()), at: time.Now().UTC().Truncate(time.Microsecond)}
	f.apiEvidence(func(conn *pgx.Conn) {
		_, err := conn.Exec(f.ctx, `
INSERT INTO step_up_challenges (id,session_id,operation_id,request_digest,challenge_expires_at,verified_at,proof_mac,proof_expires_at)
VALUES ($1,$2,'releaseAgentQuarantine',sha256('intent'::bytea),$3,$4,sha256($1::uuid::text::bytea),$3)`,
			consumption.challenge.String(), r2HumanSession, consumption.at.Add(time.Minute), consumption.at)
		check(f.t, err)
	})
	proof := secretvalue.New([]byte("quarantine fixture proof"))
	defer proof.Destroy()
	input := ports.AgentQuarantineDecision{
		Agent: r2ID(r2Agent), Incident: r2ID(rawID), Session: session,
		RequestDigest: work.Digest{1}, IdempotencyKey: "quarantine-test",
	}
	_, err := backend.ReleaseAgentQuarantine(ctx, scope, consumption, input)
	if !errors.Is(err, errcode.AUTH003) {
		f.t.Fatalf("release without MFA: %v", err)
	}
	other := input
	other.Incident, other.Proof = must((id.Random{}).New()), proof
	_, err = backend.ReleaseAgentQuarantine(ctx, scope, consumption, other)
	if !errors.Is(err, errcode.PLAN003) {
		f.t.Fatalf("release with stale incident: %v", err)
	}
	input.Proof = proof
	_, err = backend.ReleaseAgentQuarantine(ctx, scope, consumption, input)
	check(f.t, err)
}

type quarantineProof struct {
	ports.StepUpAuthenticator
	backend   *postgres.IdentityStore
	challenge work.ID
	at        time.Time
}

func (p quarantineProof) ConsumeInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession,
	intent ports.ActionIntent, token ports.StepUpToken) (ports.StepUpReceipt, error) {
	if token.Reveal(func([]byte) error { return nil }) != nil {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	rows, err := p.backend.InTenant(tx)
	if err != nil {
		return ports.StepUpReceipt{}, err
	}
	challenge := ports.ChallengeID(p.challenge)
	consumed, err := rows.ConsumeStepUp(ctx, challenge, session.ID, p.at, intent)
	if err == nil && !consumed {
		err = errcode.AUTH003
	}
	return ports.StepUpReceipt{ChallengeID: challenge, ConsumedAt: p.at}, err
}

func TestR2GatewayRejectsPublicTLSKey(t *testing.T) {
	f := r2RecoveryFixture(t)
	engine := f.roleEngine()
	gateway := f.roles["gateway"]
	f.docker("stop", f.roles["gateway"])
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chmod", roleImage, "0644", "/lab/gateway.key")
	must(engine.ContainerStart(f.ctx, gateway, client.ContainerStartOptions{}))
	f.wait("gateway rejects public TLS key", func() bool {
		state := must(engine.ContainerInspect(f.ctx, gateway, client.ContainerInspectOptions{})).Container.State
		return state != nil && state.Status == "exited" && state.ExitCode == 2
	})
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chmod", roleImage, "0640", "/lab/gateway.key")
	must(engine.ContainerStart(f.ctx, gateway, client.ContainerStartOptions{}))
	f.waitGateway()
}

func (f *r2Fixture) roleEngine() *client.Client {
	f.t.Helper()
	engine := must(client.New(client.FromEnv))
	f.t.Cleanup(func() { check(f.t, engine.Close()) })
	return engine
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

func (f *r2Fixture) assertSignerQuarantine(quarantined bool) {
	f.t.Helper()
	store := must(postgres.Open(f.ctx, f.dsns["signer"], postgres.Signer, 1))
	defer store.Close()
	scope := postgres.AgentScope{Installation: r2ID(r2Installation), Org: r2ID(r2Org), Agent: r2ID(r2Agent)}
	err := store.InAgentTx(f.ctx, scope, false, func(tx *postgres.AgentTx) error {
		_, err := tx.Identity(f.ctx)
		return err
	})
	if quarantined && !errors.Is(err, postgres.ErrNotFound) || !quarantined && err != nil {
		f.t.Fatalf("signer identity lookup with quarantine=%t: %v", quarantined, err)
	}
}
