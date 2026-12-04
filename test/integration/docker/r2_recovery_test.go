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
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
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
	f.confirmRenewalLease(replacement, next, nextHead.Counter)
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

	f.confirmRenewalLease(candidate, next, nextHead.Counter)
	if _, err := previous.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("previous stream did not close after replay and a valid replacement lease: %v", err)
	}
}

func TestR2RenewalKeepsPreviousLeaseAfterPreparedCandidateEOF(t *testing.T) {
	f := r2RecoveryFixture(t)
	peer := f.pendingRenewalPeer()
	ctx, cancel := context.WithTimeout(f.ctx, 25*time.Second)
	defer cancel()
	previous, old, oldHead := f.authenticatedStream(ctx)
	defer func() { _ = previous.CloseResponse() }()
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))

	candidate, next, nextHead := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 1, true)
	check(t, validateRenewalLease(candidate, next.SessionId, 1))
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 2, true)
	check(t, validateRenewalLease(previous, old.SessionId, 2))
	check(t, candidate.CloseRequest())
	if _, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("unconfirmed candidate did not close after EOF: %v", err)
	}
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 3, true)
	check(t, validateRenewalLease(previous, old.SessionId, 3))
}

func TestR2RenewalWithoutLocalPredecessorRequiresConfirmation(t *testing.T) {
	testR2RenewalAcrossGatewayState(t, false)
}

func TestR2RenewalAcrossTwoGatewaysRequiresConfirmation(t *testing.T) {
	testR2RenewalAcrossGatewayState(t, true)
}

func testR2RenewalAcrossGatewayState(t *testing.T, twoGateways bool) {
	t.Helper()
	f := r2RecoveryFixture(t)
	peer := f.pendingRenewalPeer()
	address := f.gateway
	if twoGateways {
		address = f.startSecondRenewalGateway()
	}
	ctx, cancel := context.WithTimeout(f.ctx, 25*time.Second)
	defer cancel()
	previous, old, head := f.authenticatedStream(ctx)
	defer func() { _ = previous.CloseResponse() }()
	f.sendRenewalHeartbeat(previous, old, head.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))
	if !twoGateways {
		closeRenewalStream(t, previous)
	}
	prior := f.renewalState()
	if prior.session != old.SessionId || prior.lease == "" || prior.activations != 0 {
		t.Fatalf("previous session lacks a confirmed lease: %+v", prior)
	}

	candidate, next, nextHead := f.authenticatedPeerStreamAt(ctx, peer, address)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 1, true)
	prepared := must(receiveAgent[*agentwire.SessionLease](candidate))
	if got := f.renewalState(); got != prior {
		t.Fatalf("preparation changed the active certificate, session or lease: before %+v, after %+v", prior, got)
	}
	f.verifyRenewalLeasePurpose(prepared, true)

	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 2, true, prepared.Signature)
	final := must(receiveAgent[*agentwire.SessionLease](candidate))
	f.verifyRenewalLeasePurpose(final, false)
	confirmed := f.renewalState()
	if confirmed.serial == prior.serial || confirmed.session != next.SessionId ||
		confirmed.lease == "" || confirmed.activations != 1 {
		t.Fatalf("confirmation did not switch exactly once: %+v", confirmed)
	}

	closeRenewalStream(t, candidate)
	rejoined, resumed, resumedHead := f.authenticatedPeerStreamAt(ctx, peer, address)
	defer func() { _ = rejoined.CloseResponse() }()
	f.sendRenewalHeartbeat(rejoined, resumed, resumedHead.Counter, 1, true)
	f.verifyRenewalLeasePurpose(must(receiveAgent[*agentwire.SessionLease](rejoined)), false)
	if got := f.renewalState(); got.serial != confirmed.serial || got.session != resumed.SessionId || got.activations != 1 {
		t.Fatalf("reconnecting repeated certificate activation: %+v", got)
	}
}

func closeRenewalStream(t *testing.T, wire agentwire.Stream) {
	t.Helper()
	check(t, wire.CloseRequest())
	if _, err := wire.Receive(); err == nil {
		t.Fatal("closed renewal stream returned another frame")
	}
}

type renewalState struct {
	serial, session, lease string
	activations            int
}

func (f *r2Fixture) renewalState() renewalState {
	f.t.Helper()
	var state renewalState
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT
 (SELECT encode(serial,'hex') FROM agent_certificates WHERE agent_id=$1 AND activated_at IS NOT NULL ORDER BY activated_at DESC LIMIT 1),
 active_session_id::text, coalesce(docker_workload_lease_until::text,''),
 (SELECT count(*) FROM audit_events WHERE action='agent.certificate.renewal' AND safe_fields->>'event'='activated')
FROM agent_progress_checkpoints WHERE agent_id=$1`, r2Agent).Scan(&state.serial, &state.session, &state.lease, &state.activations))
	return state
}

func (f *r2Fixture) verifyRenewalLeasePurpose(lease *agentwire.SessionLease, prepared bool) {
	f.t.Helper()
	public := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	preparation := must(agentwire.RenewalLeasePrepareInput(lease))
	ordinary := must(agentwire.SigningInput(lease))
	if ed25519.Verify(public, preparation, lease.Signature) != prepared ||
		ed25519.Verify(public, ordinary, lease.Signature) == prepared {
		f.t.Fatalf("wrong signature domain for prepared=%t", prepared)
	}
}

func (f *r2Fixture) startSecondRenewalGateway() string {
	f.t.Helper()
	address := r2Address(f.t)
	f.startRoleInstance("gateway", "gateway-secondary", 21002, os.Getegid(), r2Config{
		"Listen": address, "EnrollmentListen": r2Address(f.t), "NodeCA": "/ca.pem",
		"TLSKey": "/gateway.key", "TLSCertificate": "/gateway.pem",
		"GatewaySocket": r2Endpoint("/sockets/agent.sock", os.Geteuid()),
	}, "-v", f.root+"/ipc:/sockets:ro", "-v", f.root+"/ca.pem:/ca.pem:ro",
		"-v", f.root+"/gateway.key:/gateway.key:ro", "-v", f.root+"/gateway.pem:/gateway.pem:ro")
	f.waitGatewayAt(address)
	return address
}

func TestR2StandaloneGatewaySignerRejectsPendingRenewal(t *testing.T) {
	f := r2RecoveryFixture(t)
	peer := f.pendingRenewalPeer()
	address := f.startStandaloneRenewalGateway()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	previous, old, oldHead := f.authenticatedStream(ctx)
	defer func() { _ = previous.CloseResponse() }()
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))
	before := f.renewalState()

	candidate, _, _ := f.authenticatedPeerStreamAt(ctx, peer, address)
	defer func() { _ = candidate.CloseResponse() }()
	if frame, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("standalone signer did not reject the pending certificate: frame %T, error %v", frame, err)
	}
	if after := f.renewalState(); before != after {
		t.Fatalf("standalone signer changed session authority: before %+v, after %+v", before, after)
	}
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 2, true)
	check(t, validateRenewalLease(previous, old.SessionId, 2))
}

func (f *r2Fixture) startStandaloneRenewalGateway() string {
	f.t.Helper()
	const gatewayUID = 21002
	env := []string{"-e", "CODENAME_INSTALLATION_ID=" + r2Installation, "-e", "CODENAME_DATABASE_DSN_FILE=/database",
		"-e", "CODENAME_GATEWAY_SIGNER_SOCKET=/sockets/standalone.sock", "-e", "CODENAME_GATEWAY_AGENT_VERSION=0.1.0"}
	f.startRoleInstance("signer", "standalone-signer", os.Geteuid(), os.Getegid(), nil, append(slices.Clone(env),
		"-e", "CODENAME_GATEWAY_SIGNER_GATEWAY_UID="+strconv.Itoa(gatewayUID), "-e", "CODENAME_WORK_SIGNING_SEED_FILE=/work.seed",
		"-v", f.root+"/private/work.seed:/work.seed:ro", "-v", f.root+"/ipc:/sockets")...)
	f.wait("standalone signer socket", func() bool {
		_, err := os.Stat(filepath.Join(f.root, "ipc/standalone.sock"))
		return err == nil
	})
	address := r2Address(f.t)
	f.startRoleInstance("gateway", "standalone-gateway", gatewayUID, os.Getegid(), nil, append(env,
		"-e", "CODENAME_GATEWAY_SIGNER_UID="+strconv.Itoa(os.Geteuid()), "-e", "CODENAME_GATEWAY_LISTEN_ADDRESS="+address,
		"-e", "CODENAME_GATEWAY_NODE_CA_FILE=/ca.pem", "-e", "CODENAME_GATEWAY_KEY_FILE=/gateway.key",
		"-e", "CODENAME_GATEWAY_CERT_FILE=/gateway.pem", "-v", f.root+"/ipc:/sockets:ro", "-v", f.root+"/ca.pem:/ca.pem:ro",
		"-v", f.root+"/gateway.key:/gateway.key:ro", "-v", f.root+"/gateway.pem:/gateway.pem:ro")...)
	f.waitGatewayAt(address)
	return address
}

func TestR2RenewalRejoinsAfterConsecutiveLeaseResponsesAreLost(t *testing.T) {
	f := r2RecoveryFixture(t)
	peer := f.pendingRenewalPeer()
	ctx, cancel := context.WithTimeout(f.ctx, 45*time.Second)
	defer cancel()
	previous, old, oldHead := f.authenticatedStream(ctx)
	defer func() { _ = previous.CloseResponse() }()
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))

	candidate, next, nextHead := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 1, true)
	prepared := must(receiveAgent[*agentwire.SessionLease](candidate))
	f.sendRenewalHeartbeat(candidate, next, nextHead.Counter, 2, true, prepared.Signature)
	f.wait("the candidate session committed before the client reads its final response", func() bool {
		var current bool
		f.query("SELECT active_session_id::text=$2 FROM agent_progress_checkpoints WHERE agent_id=$1",
			&current, r2Agent, next.SessionId)
		return current
	})
	if _, err := previous.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("previous session remained open after confirmation: %v", err)
	}

	rejoined, resumed, head := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = rejoined.CloseResponse() }()
	f.sendRenewalHeartbeat(rejoined, resumed, head.Counter, 1, true)
	f.wait("first reconnect's lease committed without being read", func() bool {
		var issued bool
		f.query(`SELECT active_session_id::text=$2 AND observation_heartbeat_sequence=1
FROM agent_progress_checkpoints WHERE agent_id=$1`, &issued, r2Agent, resumed.SessionId)
		return issued
	})

	recovered, active, head := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = recovered.CloseResponse() }()
	f.sendRenewalHeartbeat(recovered, active, head.Counter, 1, true)
	check(t, validateRenewalLease(recovered, active.SessionId, 1))
	got := f.renewalState()
	if got.session != active.SessionId || got.activations != 1 || got.lease == "" {
		t.Fatalf("third connection did not hold the only active lease: %+v", got)
	}
	for _, superseded := range []agentwire.Stream{candidate, rejoined} {
		_, _ = superseded.Receive() // Discard an unread lease if it reached the transport.
		if _, err := superseded.Receive(); err == nil || ctx.Err() != nil {
			t.Fatalf("the superseded connection did not close: %v", err)
		}
	}
	f.assertSignerQuarantine(false)

	f.waitWithin(30*time.Second, "certificate overlap is about to end", func() bool {
		var soon bool
		f.query(`SELECT EXISTS (SELECT FROM agent_certificates WHERE agent_id=$1 AND overlap_until < clock_timestamp()+interval '5 seconds')`, &soon, r2Agent)
		return soon
	})
	f.sendRenewalHeartbeat(recovered, active, head.Counter, 2, true)
	check(t, validateRenewalLease(recovered, active.SessionId, 2))
	f.waitWithin(7*time.Second, "certificate overlap ended", func() bool {
		var expired bool
		f.query(`SELECT NOT EXISTS (SELECT FROM agent_certificates WHERE agent_id=$1 AND overlap_until > clock_timestamp())`, &expired, r2Agent)
		return expired
	})
	duplicate, _, _ := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = duplicate.CloseResponse() }()
	if frame, err := duplicate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("duplicate after the overlap was not rejected: %T, %v", frame, err)
	}
	if _, err := recovered.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("existing connection survived duplicate quarantine: %v", err)
	}
	f.assertSignerQuarantine(true)
}

func TestR2RenewalClearsReplayAtCheckpointExpiryWithoutHeartbeat(t *testing.T) {
	f := r2RecoveryFixture(t)
	previous, _, peer, ctx := f.previousRenewalSession(t)
	envelope := must(receiveAgent[*agentwire.SignedEnvelope](previous))
	receipt := f.unconfirmedReceipt(ctx, peer, envelope)
	streamCtx, cancel := context.WithTimeout(f.ctx, 45*time.Second)
	defer cancel()
	candidate, next, _ := f.authenticatedPeerStream(streamCtx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalReplay(candidate, next, receipt)
	must(receiveAgent[*agentwire.ReceiptAck](candidate))

	var admitted bool
	f.query(`SELECT renewal_replay_session::text=$2 AND renewal_replay_until > clock_timestamp()
FROM agent_progress_checkpoints WHERE agent_id=$1`, &admitted, r2Agent, next.SessionId)
	if !admitted {
		t.Fatal("receipt replay was not admitted")
	}
	f.waitWithin(time.Until(next.CheckpointProof.ExpiresAt.AsTime())+3*time.Second, "natural expiry clears all replay columns", f.renewalReplayCleared)
}

func TestR2RenewalEOFCancelsSignerWaitingToAdmitReplay(t *testing.T) {
	f := r2RecoveryFixture(t)
	previous, _, peer, ctx := f.previousRenewalSession(t)
	envelope := must(receiveAgent[*agentwire.SignedEnvelope](previous))
	receipt := f.unconfirmedReceipt(ctx, peer, envelope)
	candidate, next, _ := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()

	blocker := must(pgx.Connect(ctx, f.adminDSN))
	defer func() { check(t, blocker.Close(context.WithoutCancel(ctx))) }()
	tx := must(blocker.Begin(ctx))
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('codename.trust:' || $1::uuid::text, 0))`, r2Installation)
	check(t, err)
	admissionWaiting := func() bool {
		var waiting bool
		f.query(`SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
  AND wait_event='advisory' AND query LIKE 'SELECT pg_advisory_xact_lock(hashtextextended(''codename.trust:%')`, &waiting)
		return waiting
	}
	f.sendRenewalReplay(candidate, next, receipt)
	f.waitWithin(3*time.Second, "signer admission waiting for installation trust", admissionWaiting)
	check(t, candidate.CloseRequest())
	if _, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("candidate did not close after EOF: %v", err)
	}
	if admissionWaiting() {
		t.Fatal("signer still waiting for trust after candidate EOF")
	}
	check(t, tx.Commit(ctx))
	if !f.renewalReplayCleared() {
		t.Fatal("canceled signer admission left replay columns populated")
	}
}

func (f *r2Fixture) renewalReplayCleared() bool {
	f.t.Helper()
	var cleared bool
	f.query(`SELECT num_nonnulls(renewal_replay_session, renewal_replay_for, renewal_replay_until,
  renewal_replay_through, renewal_replay_after)=0 FROM agent_progress_checkpoints WHERE agent_id=$1`, &cleared, r2Agent)
	return cleared
}

func TestR2RenewalEOFCancelsReceiptBeforeWorkerCommit(t *testing.T) {
	testR2RenewalReplayInvalidatedBeforeCommit(t, false)
}

func TestR2RenewalExpiryCancelsReceiptBeforeWorkerCommit(t *testing.T) {
	testR2RenewalReplayInvalidatedBeforeCommit(t, true)
}

func testR2RenewalReplayInvalidatedBeforeCommit(t *testing.T, expire bool) {
	t.Helper()
	f := r2RecoveryFixture(t)
	previous, _, peer, ctx := f.previousRenewalSession(t)
	envelope := must(receiveAgent[*agentwire.SignedEnvelope](previous))
	receipt := f.unconfirmedReceipt(ctx, peer, envelope)
	candidate, next, _ := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()

	// Drive the same worker receipt transaction with a barrier after its write.
	// The product worker is paused only after it publishes the signed envelope.
	engine, worker := f.roleEngine(), f.roles["worker"]
	must(engine.ContainerPause(ctx, worker, client.ContainerPauseOptions{}))
	defer func() {
		_, err := engine.ContainerUnpause(context.WithoutCancel(ctx), worker, client.ContainerUnpauseOptions{})
		check(t, err)
	}()
	f.sendRenewalReplay(candidate, next, receipt)
	written, release, done := f.holdRenewalReceiptBeforeCommit(ctx)
	defer release()
	select {
	case <-written:
	case err := <-done:
		t.Fatalf("receipt transaction exited before the barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	if expire {
		f.sql("UPDATE agent_progress_checkpoints SET renewal_replay_until=clock_timestamp() WHERE agent_id=$1", r2Agent)
	} else {
		f.assertRenewalReplayClearedOnEOF(ctx, candidate)
	}
	release()
	check(t, <-done)
	var rejected bool
	f.query("SELECT EXISTS (SELECT FROM audit_events WHERE action='agent.receipt' AND result='denied')", &rejected)
	if !rejected {
		t.Fatal("worker did not reject the revoked replay")
	}
	var committed int
	f.query("SELECT count(*) FROM work_receipts", &committed)
	if committed != 0 {
		t.Fatal("revoked replay committed after EOF")
	}
}

func (f *r2Fixture) assertRenewalReplayClearedOnEOF(ctx context.Context, candidate agentwire.Stream) {
	f.t.Helper()
	check(f.t, candidate.CloseRequest())
	if _, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		f.t.Fatalf("candidate EOF did not cancel replay: %v", err)
	}
	if !f.renewalReplayCleared() {
		f.t.Fatal("candidate replay remains admitted after EOF")
	}
}

func (f *r2Fixture) holdRenewalReceiptBeforeCommit(ctx context.Context) (<-chan struct{}, func(), <-chan error) {
	f.t.Helper()
	installation, org := r2ID(r2Installation), r2ID(r2Org)
	worker := must(postgres.OpenWorker(ctx, f.dsns["worker"], installation, 2, postgres.DefaultLeaseTTL))
	actor := must(model.NewSubject(model.SubjectID(r2ID("00000000-0000-4000-8000-000000000031")), model.SubjectSystem))
	scope := must(model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: org}))
	written, unblock, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		defer worker.Close()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			processed, err := worker.WithReceipt(ctx, scope, func(ctx context.Context, tx ports.TenantTx, frame []byte) error {
				if err := recordRenewalReceipt(ctx, tx, org, frame); err != nil {
					return err
				}
				close(written)
				select {
				case <-unblock:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			if err != nil || processed {
				done <- err
				return
			}
			select {
			case <-tick.C:
			case <-ctx.Done():
				done <- ctx.Err()
				return
			}
		}
	}()
	return written, sync.OnceFunc(func() { close(unblock) }), done
}

func recordRenewalReceipt(ctx context.Context, tx ports.TenantTx, org work.ID, frame []byte) error {
	verified, err := (signing.NodeReceipts{Authorities: tx.(ports.ReceiptAuthorities)}).VerifyReceipt(ctx, org, frame)
	if err != nil {
		return err
	}
	return tx.(interface {
		RecordNodeReceipt(context.Context, ports.LeaseFence, ports.StepReceipt, ports.VerifiedReport,
			ports.ID, string, uint64, uint64, string, []byte, []byte) error
	}).RecordNodeReceipt(ctx, verified.Fence, verified.Receipt, verified.Report, verified.TargetID, verified.Phase,
		verified.EnvelopeSequence, verified.Counter, verified.KeyID, verified.SigningBytes, verified.Signature)
}

func TestR2RenewalRejectsReceiptAlreadyConfirmedInHello(t *testing.T) {
	f := r2RecoveryFixture(t)
	previous, old, peer, ctx := f.previousRenewalSession(t)
	envelope := must(receiveAgent[*agentwire.SignedEnvelope](previous))
	receipt := f.unconfirmedReceipt(ctx, peer, envelope)
	f.sendRenewalReplay(previous, old, receipt)
	checkAck := must(receiveAgent[*agentwire.ReceiptAck](previous))
	if checkAck.CommittedReportSequence != 1 {
		t.Fatal("first receipt was not confirmed by the previous session")
	}
	unconfirmed := f.finishUnconfirmedReceipt(ctx, peer, envelope, receipt)

	candidate, next, head := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	if next.ExpectedJournalCounter != 1 || head.Counter != 2 {
		t.Fatal("candidate does not have a confirmed and an unconfirmed receipt")
	}
	f.sendRenewalReplay(candidate, next, unconfirmed)
	if ack := must(receiveAgent[*agentwire.ReceiptAck](candidate)); ack.CommittedReportSequence != 2 {
		t.Fatal("candidate did not receive acknowledgment for its unconfirmed receipt")
	}
	f.sendRenewalReplay(candidate, next, receipt)
	if _, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("receipt at the checkpoint lower bound was acknowledged: %v", err)
	}
}

func TestR2RenewalRejectsReceiptAboveSignedJournalHead(t *testing.T) {
	f := r2RecoveryFixture(t)
	previous, _, peer, ctx := f.previousRenewalSession(t)
	envelope := must(receiveAgent[*agentwire.SignedEnvelope](previous))
	receipt := f.unconfirmedReceipt(ctx, peer, envelope)
	candidate, next, head := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.sendRenewalReplay(candidate, next, receipt)
	if ack := must(receiveAgent[*agentwire.ReceiptAck](candidate)); ack.CommittedReportSequence != head.Counter {
		t.Fatal("candidate did not reach its signed journal head")
	}

	receipt.ReportProof.ReportSequence, receipt.ReportProof.JournalCounter = head.Counter+1, head.Counter+1
	f.sendRenewalReplay(candidate, next, receipt)
	if _, err := candidate.Receive(); err == nil || ctx.Err() != nil {
		t.Fatalf("receipt above the signed journal head was acknowledged: %v", err)
	}
	var counter uint64
	f.query("SELECT counter FROM agent_progress_checkpoints WHERE agent_id=$1", &counter, r2Agent)
	if counter != head.Counter {
		t.Fatal("receipt above the signed journal head changed the checkpoint")
	}
}

func (f *r2Fixture) previousRenewalSession(t *testing.T) (agentwire.Stream, *agentwire.HelloResult, r2Peer, context.Context) {
	t.Helper()
	peer := f.pendingRenewalPeer()
	f.publish()
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	t.Cleanup(cancel)
	previous, old, oldHead := f.authenticatedStream(ctx)
	t.Cleanup(func() { _ = previous.CloseResponse() })
	f.sendRenewalHeartbeat(previous, old, oldHead.Counter, 1, true)
	check(t, validateRenewalLease(previous, old.SessionId, 1))
	return previous, old, peer, ctx
}

func (f *r2Fixture) finishUnconfirmedReceipt(ctx context.Context, peer r2Peer, envelope *agentwire.SignedEnvelope, accepted *agentwire.Receipt) *agentwire.Receipt {
	f.t.Helper()
	j := must(journal.Open(ctx, peer.journal, peer.agent))
	defer func() { check(f.t, j.Close()) }()
	finished := workcodec.Clone(accepted)
	finished.ReceiptPhase, finished.Code = workcodec.Rejected, string(errcode.RUN002)
	key := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	check(f.t, j.Finish(ctx, envelope, finished, hex.EncodeToString(key[:])))
	return finished
}

func (f *r2Fixture) confirmRenewalLease(wire agentwire.Stream, cp *agentwire.HelloResult, counter uint64) {
	f.t.Helper()
	f.sendRenewalHeartbeat(wire, cp, counter, 1, true)
	prepared := must(receiveAgent[*agentwire.SessionLease](wire))
	f.sendRenewalHeartbeat(wire, cp, counter, 2, true, prepared.Signature)
	check(f.t, validateRenewalLease(wire, cp.SessionId, 2))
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

func (f *r2Fixture) sendRenewalHeartbeat(wire agentwire.Stream, cp *agentwire.HelloResult, counter, sequence uint64, valid bool, signatures ...[]byte) {
	f.t.Helper()
	digest := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	proof := &agentwire.ReportProof{AgentId: r2Agent, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
		KeyId: hex.EncodeToString(digest[:]), ReportSequence: sequence, JournalCounter: counter}
	beat := &agentwire.Heartbeat{SessionId: cp.SessionId, Sequence: sequence, TrustGeneration: cp.TrustGeneration,
		EnrollmentGeneration: cp.EnrollmentGeneration, SentAt: agentwire.Timestamp(time.Now()), Writable: true, ReportProof: proof}
	if len(signatures) != 0 {
		beat.RenewalLeaseSignature = signatures[0]
	}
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
	wire, cp, head := f.authenticatedStream(f.ctx)
	f.sendRenewalHeartbeat(wire, cp, head.Counter, 1, true)
	check(t, validateRenewalLease(wire, cp.SessionId, 1))
	defer func() { _ = wire.CloseRequest(); _ = wire.CloseResponse() }()
	f.assertSignerQuarantine(false)
	f.triggerQuarantine()
	f.assertSignerQuarantine(true)
	must(f.roleEngine().ContainerRestart(f.ctx, f.roles["gateway"], client.ContainerRestartOptions{}))
	f.waitGateway()
	f.assertQuarantined()
	f.releaseQuarantine()
	f.assertSignerQuarantine(false)
	resumed, cp, head := f.authenticatedStream(f.ctx)
	f.sendRenewalHeartbeat(resumed, cp, head.Counter, 1, true)
	check(t, validateRenewalLease(resumed, cp.SessionId, 1))
	defer func() { _ = resumed.CloseRequest(); _ = resumed.CloseResponse() }()
	f.triggerQuarantine()
	var incidents, active int
	f.query("SELECT count(*) FROM agent_identity_quarantines WHERE agent_id=$1", &incidents, r2Agent)
	f.query("SELECT count(*) FROM agent_identity_quarantines WHERE agent_id=$1 AND released_at IS NULL", &active, r2Agent)
	if incidents != 2 || active != 1 {
		t.Fatalf("quarantine history=%d active=%d", incidents, active)
	}
	f.assertQuarantinePolicies()
}

func (f *r2Fixture) triggerQuarantine() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	wire, _, _ := f.authenticatedStream(ctx)
	defer func() { _ = wire.CloseResponse() }()
	if frame, err := wire.Receive(); err == nil || ctx.Err() != nil {
		f.t.Fatalf("duplicate was not rejected: %T, %v", frame, err)
	}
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
	f.waitGatewayAt(f.gateway)
}

func (f *r2Fixture) waitGatewayAt(address string) {
	f.t.Helper()
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	f.wait("gateway listener", func() bool {
		req := must(http.NewRequestWithContext(f.ctx, http.MethodGet, "http://"+address, nil))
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
