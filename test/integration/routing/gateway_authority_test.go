//go:build integration

package routing_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestGatewaySessionAuthorityPostgres(t *testing.T) {
	keys := routeCertificates(t)
	db := openRouteDatabase(t, keys, "10.12.0.2")
	store, err := postgres.Open(db.ctx, db.roles["signer"], postgres.Signer, 2)
	check(t, err)
	t.Cleanup(store.Close)
	key, err := signing.NewEd25519(keys.work.Seed())
	check(t, err)
	authority := bootstrap.GatewaySessionSigner{Store: store, Installation: routeID(edgeInstall), Key: key,
		Compatibility: agentwire.Compatibility{Version: "0.3.0", MinProtocol: 1, Protocol: 1, JournalSchema: 1}}
	fixture := &gatewayAuthorityFixture{db: db, authority: &authority, keys: keys}
	t.Run("GatewayDatabaseRoleCannotReadOrSign", fixture.gatewayRole)
	t.Run("UnregisteredAndLockedLeafsAreDenied", fixture.identity)
	t.Run("ProofLeaseAndAckAreBoundToCommittedState", fixture.session)
}

type gatewayAuthorityFixture struct {
	db        *routeDatabase
	authority *bootstrap.GatewaySessionSigner
	keys      routePKI
}

func (f *gatewayAuthorityFixture) gatewayRole(t *testing.T) {
	gatewayDB := routePool(t, f.db.ctx, f.db.roles["gateway"], "gateway")
	for _, query := range []string{
		"SELECT certificate_chain_der FROM agent_certificates",
		"SELECT public_key FROM trust_keys",
		"SELECT active_session_id FROM agent_progress_checkpoints",
		"UPDATE agent_progress_checkpoints SET active_session_id=gen_random_uuid()",
		"SELECT report_content_digest FROM work_receipts",
	} {
		_, err := gatewayDB.Exec(f.db.ctx, query)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatalf("gateway DB role executed %q: %v", query, err)
		}
	}
}

func (f *gatewayAuthorityFixture) identity(t *testing.T) {
	leaf := f.keys.node.Leaf.Raw
	forged := bytes.Clone(leaf)
	forged[len(forged)-1] ^= 1
	f.deny(t, cpipc.GatewaySessionRequest{Action: "authenticate", Leaf: forged})
	f.deny(t, cpipc.GatewaySessionRequest{Action: "authenticate", Leaf: f.keys.server.Leaf.Raw})
	f.db.exec(f.db.admin, "UPDATE installations SET issuance_locked=true WHERE id=$1", edgeInstall)
	f.deny(t, cpipc.GatewaySessionRequest{Action: "authenticate", Leaf: leaf})
	f.db.exec(f.db.admin, "UPDATE installations SET issuance_locked=false WHERE id=$1", edgeInstall)
	hello := f.hello(t)
	hello.OrgId = randomRouteID(t).String()
	f.deny(t, f.request(t, "offer", work.ID{}, hello))
}

func (f *gatewayAuthorityFixture) session(t *testing.T) {
	hello := f.hello(t)
	missing := cpipc.GatewaySessionRequest{Action: "lease", Leaf: f.keys.node.Leaf.Raw, Session: randomRouteID(t)}
	f.deny(t, missing)
	f.db.exec(f.db.admin, "UPDATE trust_keys SET revoked_at=clock_timestamp() WHERE installation_id=$1 AND key_id=$2", edgeInstall, edgeKey)
	f.deny(t, f.request(t, "offer", work.ID{}, hello))
	f.db.exec(f.db.admin, "UPDATE trust_keys SET revoked_at=NULL WHERE installation_id=$1 AND key_id=$2", edgeInstall, edgeKey)

	out, err := f.authority.Call(f.db.ctx, f.request(t, "offer", work.ID{}, hello))
	check(t, err)
	cp := new(agentwire.HelloResult)
	check(t, agentwire.Decode(out.Frame, cp))
	check(t, verifyGatewayTestSignature(cp, cp.CheckpointProof.Signature, f.keys.work.Public().(ed25519.PublicKey)))
	session := routeID(cp.SessionId)
	if cp.PolicyGeneration != 1 || cp.ExpectedJournalCounter != 0 || !bytes.Equal(cp.CheckpointProof.ClientNonce, hello.ClientNonce) {
		t.Fatalf("unexpected signed checkpoint: %v", cp)
	}
	f.confirm(t, hello, cp, session)
	_, err = f.authority.Call(f.db.ctx, cpipc.GatewaySessionRequest{Action: "close", Leaf: f.keys.node.Leaf.Raw, Session: session})
	check(t, err)
	cp, session = f.confirmReplacementClearsReplay(t, hello)
	f.lease(t, cp, session)
	f.ack(t, session)
	t.Run("LogGrantRequiresCurrentSigningKeyAndSource", func(t *testing.T) { f.logGrant(t, session) })
	active := cpipc.GatewaySessionRequest{Action: "check", Leaf: f.keys.node.Leaf.Raw, Session: session}
	_, err = f.authority.Call(f.db.ctx, active)
	check(t, err)
	f.db.exec(f.db.admin, "UPDATE organizations SET policy_generation=policy_generation+1 WHERE id=$1", edgeOrg)
	f.deny(t, active)
	f.deny(t, cpipc.GatewaySessionRequest{Action: "ack", Leaf: f.keys.node.Leaf.Raw, Session: session, Sequence: 1})
	f.db.exec(f.db.admin, "UPDATE agent_certificates SET revoked_at=clock_timestamp() WHERE org_id=$1 AND agent_id=$2", edgeOrg, edgeAgent)
	f.deny(t, cpipc.GatewaySessionRequest{Action: "check", Leaf: f.keys.node.Leaf.Raw})
}

func (f *gatewayAuthorityFixture) hello(t *testing.T) *agentwire.Hello {
	t.Helper()
	out, err := f.authority.Call(f.db.ctx, cpipc.GatewaySessionRequest{Action: "authenticate", Leaf: f.keys.node.Leaf.Raw})
	check(t, err)
	hello := new(agentwire.Hello)
	check(t, agentwire.Decode(out.Frame, hello))
	if hello.OrgId != edgeOrg || hello.AgentId != edgeAgent || hello.TargetId != edgeTarget || len(hello.Roles) != 1 {
		t.Fatalf("unexpected authoritative identity: %v", hello)
	}
	hello.ClientNonce = bytes.Repeat([]byte{1}, 32)
	hello.JournalDigest = make([]byte, 32)
	hello.JournalInstance = randomRouteID(t).String()
	hello.JournalSchemaVersion, hello.ProtocolVersion, hello.MinProtocolVersion = 1, 1, 1
	hello.AgentVersion = "0.3.0"
	return hello
}

func (f *gatewayAuthorityFixture) confirm(t *testing.T, hello *agentwire.Hello, cp *agentwire.HelloResult, session work.ID) {
	t.Helper()
	proof := &agentwire.JournalProof{JournalInstance: hello.JournalInstance, JournalDigest: hello.JournalDigest,
		SessionChallenge: cp.SessionChallenge, ReportProof: gatewayTestProof(cp, 0)}
	f.deny(t, f.request(t, "confirm", session, proof))
	f.sign(t, proof, proof.ReportProof)
	result, err := f.authority.Call(f.db.ctx, f.request(t, "confirm", session, proof))
	check(t, err)
	if agentwire.ObservationMode(result.Mode) != agentwire.Normal {
		t.Fatalf("signer confirmed proof with mode %d", result.Mode)
	}
	f.deny(t, f.request(t, "confirm", session, proof))
	ref := ports.AgentSessionRef{AgentID: routeID(edgeAgent), SessionID: session, EnrollmentGeneration: 1, TrustGeneration: 1}
	report, err := f.authority.Report(f.db.ctx, ports.RouteReportSessionRequest{Organization: routeID(edgeOrg), Session: ref})
	check(t, err)
	if report.Target != routeID(edgeTarget) || report.KeyID != nodeKey || report.Challenge != work.Digest(cp.SessionChallenge) {
		t.Fatalf("report authority does not match the proof: %+v", report)
	}
	_, err = f.authority.Report(f.db.ctx, ports.RouteReportSessionRequest{Organization: randomRouteID(t), Session: ref})
	if !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("other organization resolved a report session: %v", err)
	}
}

func (f *gatewayAuthorityFixture) confirmReplacementClearsReplay(t *testing.T, hello *agentwire.Hello) (*agentwire.HelloResult, work.ID) {
	t.Helper()
	f.db.exec(f.db.admin, `UPDATE agent_progress_checkpoints SET renewal_replay_session=gen_random_uuid(),
renewal_replay_for=active_session_id, renewal_replay_until=now()+interval '1 minute',
renewal_replay_through=2, renewal_replay_after=0 WHERE org_id=$1 AND agent_id=$2`, edgeOrg, edgeAgent)
	result, err := f.authority.Call(f.db.ctx, f.request(t, "offer", work.ID{}, hello))
	check(t, err)
	cp := new(agentwire.HelloResult)
	check(t, agentwire.Decode(result.Frame, cp))
	session := routeID(cp.SessionId)
	f.confirm(t, hello, cp, session)
	var cleared bool
	check(t, f.db.admin.QueryRow(f.db.ctx, `SELECT num_nonnulls(renewal_replay_session, renewal_replay_for,
renewal_replay_until, renewal_replay_through, renewal_replay_after)=0
FROM agent_progress_checkpoints WHERE org_id=$1 AND agent_id=$2`, edgeOrg, edgeAgent).Scan(&cleared))
	if !cleared {
		t.Fatal("gateway confirmation kept the previous replay authorization")
	}
	return cp, session
}

func (f *gatewayAuthorityFixture) lease(t *testing.T, cp *agentwire.HelloResult, session work.ID) {
	t.Helper()
	beat := &agentwire.Heartbeat{SessionId: cp.SessionId, TrustGeneration: 1, EnrollmentGeneration: 1,
		Sequence: 1, Writable: true, SentAt: agentwire.Timestamp(time.Now()), ReportProof: gatewayTestProof(cp, 1)}
	f.deny(t, f.request(t, "lease", session, beat))
	beat.ReportProof.JournalCounter = 1
	f.sign(t, beat, beat.ReportProof)
	f.deny(t, f.request(t, "lease", session, beat))
	beat.ReportProof.JournalCounter = 0
	f.sign(t, beat, beat.ReportProof)
	req := f.request(t, "lease", session, beat)
	out, err := f.authority.Call(f.db.ctx, req)
	check(t, err)
	lease := new(agentwire.SessionLease)
	check(t, agentwire.Decode(out.Frame, lease))
	check(t, verifyGatewayTestSignature(lease, lease.Signature, f.keys.work.Public().(ed25519.PublicKey)))
	if lease.SessionId != cp.SessionId || lease.Sequence != 1 || lease.ExpiresAt.AsTime().Sub(lease.IssuedAt.AsTime()) > 30*time.Second {
		t.Fatalf("invalid signed lease: %v", lease)
	}
	f.deny(t, req)
}

func (f *gatewayAuthorityFixture) ack(t *testing.T, session work.ID) {
	t.Helper()
	req := cpipc.GatewaySessionRequest{Action: "ack", Leaf: f.keys.node.Leaf.Raw, Session: session, Sequence: 1}
	out, err := f.authority.Call(f.db.ctx, req)
	check(t, err)
	if !out.Pending || len(out.Frame) != 0 {
		t.Fatalf("signer acknowledged an uncommitted receipt: %+v", out)
	}
	req.Sequence = 2
	f.deny(t, req)
	var stored string
	var counter uint64
	check(t, f.db.admin.QueryRow(f.db.ctx, "SELECT active_session_id::text,counter FROM agent_progress_checkpoints WHERE org_id=$1 AND agent_id=$2",
		edgeOrg, edgeAgent).Scan(&stored, &counter))
	if stored != session.String() || counter != 0 {
		t.Fatalf("uncommitted report changed the checkpoint: session=%s counter=%d", stored, counter)
	}
}

func (f *gatewayAuthorityFixture) logGrant(t *testing.T, session work.ID) {
	t.Helper()
	store, err := postgres.OpenWorker(f.db.ctx, f.db.roles["worker"], routeID(edgeInstall), 2, time.Minute)
	check(t, err)
	t.Cleanup(store.Close)
	scope := ports.LogSession{Installation: routeID(edgeInstall), Organization: routeID(edgeOrg),
		Session: ports.AgentSessionRef{AgentID: routeID(edgeAgent), SessionID: session, EnrollmentGeneration: 1, TrustGeneration: 1}}
	source := ports.LogSource{Organization: scope.Organization, Agent: scope.Session.AgentID,
		Application: routeID(edgeApp), Service: routeID(edgeService), Epoch: routeID(edgeLogEpoch), Kind: "runtime"}
	badSource := source
	badSource.Service = randomRouteID(t)
	_, err = store.LogCursor(f.db.ctx, scope, badSource)
	requireRouteError(t, err, errcode.AGENT003)
	badSource.Organization = randomRouteID(t)
	_, err = store.LogCursor(f.db.ctx, scope, badSource)
	requireRouteError(t, err, errcode.AGENT003)
	at := time.Now().Add(-time.Second)
	_, err = store.LogGrantKey(f.db.ctx, scope, "unregistered", at, at.Add(30*time.Second))
	requireRouteError(t, err, errcode.AGENT003)
	grant := ports.LogGrantSigning{Session: scope, Source: source, Stream: randomRouteID(t), IssuedAt: at, ExpiresAt: at.Add(30 * time.Second)}
	raw, err := f.authority.Store.SignLogGrant(f.db.ctx, grant, [32]byte{}, func(string) ([]byte, error) {
		t.Fatal("missing trust key reached the signing callback")
		return nil, errcode.AGENT003
	})
	requireRouteError(t, err, errcode.AGENT003)
	if len(raw) != 0 {
		t.Fatal("signer returned a grant for an unregistered key")
	}
	authority := bootstrap.EdgeSigner{Store: f.authority.Store, Installation: scope.Installation, Key: f.authority.Key}
	grant.ExpiresAt = at.Add(61 * time.Second)
	_, err = authority.SignLogGrant(f.db.ctx, grant)
	requireRouteError(t, err, cpipc.ErrDenied)
	grant.ExpiresAt = at.Add(30 * time.Second)
	raw, err = authority.SignLogGrant(f.db.ctx, grant)
	check(t, err)
	frame := new(agentwire.DataStreamGrant)
	check(t, agentwire.Decode(raw, frame))
	if frame.AgentId != edgeAgent || frame.SessionId != session.String() || frame.Cursor.GetSpoolEpoch() != edgeLogEpoch {
		t.Fatalf("log grant lost the active session binding: %v", frame)
	}
}

func gatewayTestProof(cp *agentwire.HelloResult, sequence uint64) *agentwire.ReportProof {
	return &agentwire.ReportProof{AgentId: cp.AgentId, SessionId: cp.SessionId, KeyId: nodeKey,
		SessionChallenge: cp.SessionChallenge, ReportSequence: sequence}
}

func (f *gatewayAuthorityFixture) sign(t *testing.T, frame agentwire.Message, proof *agentwire.ReportProof) {
	t.Helper()
	preimage, err := agentwire.SigningInput(frame)
	check(t, err)
	proof.Signature = ed25519.Sign(f.keys.node.PrivateKey.(ed25519.PrivateKey), preimage)
}

func (f *gatewayAuthorityFixture) request(t *testing.T, action string, session work.ID, frame agentwire.Message) cpipc.GatewaySessionRequest {
	t.Helper()
	raw, err := agentwire.Encode(frame)
	check(t, err)
	return cpipc.GatewaySessionRequest{Action: action, Session: session, Leaf: f.keys.node.Leaf.Raw, Frame: raw}
}

func (f *gatewayAuthorityFixture) deny(t *testing.T, req cpipc.GatewaySessionRequest) {
	t.Helper()
	response, err := f.authority.Call(f.db.ctx, req)
	if !errors.Is(err, cpipc.ErrDenied) || len(response.Frame) != 0 {
		t.Fatalf("signer accepted rejected %q: result=%+v error=%v", req.Action, response, err)
	}
}

func verifyGatewayTestSignature(frame agentwire.Message, signature []byte, public ed25519.PublicKey) error {
	preimage, err := agentwire.SigningInput(frame)
	if err != nil {
		return err
	}
	if !ed25519.Verify(public, preimage, signature) {
		return errors.New("invalid signer signature")
	}
	return nil
}
