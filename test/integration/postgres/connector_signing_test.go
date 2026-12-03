//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/workcodec"
)

type connectorSigningKey struct{ ed25519.PrivateKey }

func (k connectorSigningKey) PublicKey() [32]byte { return [32]byte(k.Public().(ed25519.PublicKey)) }
func (k connectorSigningKey) Sign(body []byte) ([]byte, error) {
	return ed25519.Sign(k.PrivateKey, body), nil
}

type connectorSigningFixture struct {
	*edgeProviderFixture
	signer         bootstrap.EdgeSigner
	agent, session work.ID
}

func (f *edgeProviderFixture) connectorSigning(t *testing.T, dsn string) *connectorSigningFixture {
	t.Helper()
	store, err := postgres.Open(f.ctx, dsn, postgres.Signer, 2)
	require(t, err)
	t.Cleanup(store.Close)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	delivery := sha256.Sum256(public)
	fingerprint := sha256.Sum256(delivery[:])
	agent, session := newFixtureID(t), newFixtureID(t)
	f.exec(t, `INSERT INTO codename.trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES ($1,'connector-fixture','work-signing',1,$2,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
		f.install.String(), public)
	f.exec(t, `INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
enrollment_generation,trust_generation,approved_at) VALUES($1,$2,$3,ARRAY['edge']::codename.agent_role[],$4,$5,1,1,clock_timestamp())`,
		f.org.String(), agent.String(), f.target.String(), fingerprint[:], delivery[:])
	f.exec(t, `INSERT INTO codename.agent_sealing_keys(org_id,agent_id,enrollment_generation,key_id,public_key)
VALUES ($1,$2,1,sha256($3),$3)`, f.org.String(), agent.String(), delivery[:])
	f.exec(t, `INSERT INTO codename.agent_certificates(org_id,agent_id,serial,trust_generation,enrollment_generation,
certificate_chain_der,issued_at,expires_at,activated_at) VALUES ($1,$2,'\x01',1,1,'\x01',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',clock_timestamp())`,
		f.org.String(), agent.String())
	f.exec(t, `INSERT INTO codename.agent_progress_checkpoints(org_id,agent_id,enrollment_generation,trust_generation,
journal_instance,counter,journal_digest,active_session_id,observed_at) VALUES ($1,$2,1,1,$3,0,sha256(''::bytea),$4,clock_timestamp())`,
		f.org.String(), agent.String(), newFixtureID(t).String(), session.String())
	return &connectorSigningFixture{f, bootstrap.EdgeSigner{Store: store, Installation: f.install, Key: connectorSigningKey{key}}, agent, session}
}

// proposeStep prepares the connector delivery the worker's own view of the
// tunnel yields and asks the signer for it.
func (f *connectorSigningFixture) proposeStep(t *testing.T, parent ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	t.Helper()
	c, err := f.worker.TunnelConnectorClaim(f.ctx, parent.Fence, 2)
	require(t, err)
	raw, err := workcodec.EncodeTunnelConnector(c.Tunnel, c.Group, c.Remote, c.Secret, c.Version, c.Session, c.DeliveryKey, []byte("fixture-seal"), false)
	require(t, err)
	approved, err := signer.PrepareTunnelConnector(c.TunnelConnectorBinding, raw)
	require(t, err)
	key := parent.Key
	key.Step = 2
	require(t, f.worker.EnsureStep(f.ctx, key, approved.Digest(), c.Target, c.Agent))
	lease, err := f.worker.Acquire(f.ctx, key)
	require(t, err)
	require(t, f.worker.PrepareTunnelConnector(f.ctx, lease, c, raw))
	return f.signer.SignTunnelConnector(f.ctx, ports.ApprovedStepRef{Key: key, Fence: lease})
}

func (f *connectorSigningFixture) signApproved(t *testing.T, parent ports.ApprovedStepRef) {
	t.Helper()
	signed, err := f.proposeStep(t, parent)
	require(t, err)
	f.checkSignature(t, ports.WirePayload(signed).Bytes(), work.ID{})
}

// refuseForgedStep covers RESTC-001 for operation deliveries: a remote tunnel
// identity the worker rewrote is not the one the signer first signed.
func (f *connectorSigningFixture) refuseForgedStep(t *testing.T, parent ports.ApprovedStepRef) {
	t.Helper()
	restore := f.forgeRemote(t)
	_, err := f.proposeStep(t, parent)
	restore()
	if !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("worker가 바꾼 원격 터널 ID로 회전 전달 작업에 서명했습니다: %v", err)
	}
}

func (f *connectorSigningFixture) forgeRemote(t *testing.T) func() {
	t.Helper()
	var remote string
	require(t, f.admin.QueryRow(f.ctx, "SELECT remote_id::text FROM codename.tunnels WHERE org_id=$1 AND group_id=$2",
		f.org.String(), f.group.String()).Scan(&remote))
	const set = "UPDATE codename.tunnels SET remote_id=$3 WHERE org_id=$1 AND group_id=$2"
	f.exec(t, set, f.org.String(), f.group.String(), newFixtureID(t).String())
	return func() { f.exec(t, set, f.org.String(), f.group.String(), remote) }
}

// reconnectRequest is the redelivery the worker proposes from its own view of
// the connected tunnel.
func (f *connectorSigningFixture) reconnectRequest(t *testing.T) (cpipc.ConnectorReconnect, work.ID) {
	t.Helper()
	claim, _, err := f.worker.ActiveTunnelConnector(f.ctx, f.org, f.group)
	require(t, err)
	if claim.Agent != f.agent || claim.Session == (work.ID{}) {
		t.Fatal("연결된 터널의 현재 등록 및 세션을 찾지 못함")
	}
	request := cpipc.ConnectorReconnect{Organization: f.org, Group: f.group, Tunnel: claim.Tunnel}
	request.Input, err = workcodec.EncodeTunnelConnector(claim.Tunnel, claim.Group, claim.Remote, claim.Secret,
		claim.Version, claim.Session, claim.DeliveryKey, []byte("fixture-seal"), false)
	require(t, err)
	return request, claim.Session
}

// checkSignerAuthority covers RESTC-001 for redelivery: what the worker records
// about a tunnel neither names the remote tunnel nor decides the signature.
func (f *connectorSigningFixture) checkSignerAuthority(t *testing.T) {
	t.Helper()
	var readable bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT bool_or(has_column_privilege('codename_signer','codename.'||relation,field,'SELECT'))
		FROM (VALUES ('tunnels','phase'),('tunnels','remote_id'),('tunnels','observed_generation'),('servers','isolation_degraded')) v(relation,field)`).Scan(&readable))
	if readable {
		t.Fatal("signer가 worker 관측 열을 읽을 수 있습니다")
	}
	approved, session := f.reconnectRequest(t)
	restore := f.forgeRemote(t)
	forged, _ := f.reconnectRequest(t)
	_, err := f.signer.SignConnectorReconnect(f.ctx, forged)
	restore()
	if !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("worker가 바꾼 원격 터널 ID로 재전달 작업에 서명했습니다: %v", err)
	}
	tunnel := []any{f.org.String(), f.group.String()}
	server := []any{f.org.String(), f.node.String()}
	f.exec(t, "UPDATE codename.tunnels SET phase='Rotating',observed_generation=generation-1 WHERE org_id=$1 AND group_id=$2", tunnel...)
	f.exec(t, "UPDATE codename.servers SET isolation_degraded=true WHERE org_id=$1 AND id=$2", server...)
	signed, err := f.signer.SignConnectorReconnect(f.ctx, approved)
	f.exec(t, "UPDATE codename.servers SET isolation_degraded=false WHERE org_id=$1 AND id=$2", server...)
	f.exec(t, "UPDATE codename.tunnels SET phase='Connected',observed_generation=generation WHERE org_id=$1 AND group_id=$2", tunnel...)
	require(t, err)
	f.checkSignature(t, signed, session)
	// Redelivery never establishes the identity: without a signed connect delivery
	// on the signer's ledger there is nothing to redeliver.
	const relabel = "UPDATE codename.step_signing_intents SET authorized_action=$3 WHERE org_id=$1 AND resource_id=$2"
	f.exec(t, relabel, f.org.String(), approved.Tunnel.String(), "RetireTunnelConnector")
	_, err = f.signer.SignConnectorReconnect(f.ctx, approved)
	f.exec(t, relabel, f.org.String(), approved.Tunnel.String(), "EnsureTunnelConnector")
	if !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("서명한 연결 전달이 없는 터널의 재전달 작업에 서명했습니다: %v", err)
	}
}

// refuseReconnectDuringOperation covers RESTC-001: an approved tunnel operation
// stops redelivery even when the worker's markers still read as connected.
func (f *connectorSigningFixture) refuseReconnectDuringOperation(t *testing.T) {
	t.Helper()
	tunnel := []any{f.org.String(), f.group.String()}
	f.exec(t, "UPDATE codename.tunnels SET observed_generation=generation WHERE org_id=$1 AND group_id=$2", tunnel...)
	request, _ := f.reconnectRequest(t)
	_, err := f.signer.SignConnectorReconnect(f.ctx, request)
	f.exec(t, "UPDATE codename.tunnels SET observed_generation=generation-1 WHERE org_id=$1 AND group_id=$2", tunnel...)
	if !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("진행 중인 터널 연산이 있는데 재전달 작업에 서명했습니다: %v", err)
	}
}

func (f *connectorSigningFixture) signReconnect(t *testing.T) {
	t.Helper()
	request, session := f.reconnectRequest(t)
	if session != f.session {
		t.Fatal("연결된 터널의 현재 등록 및 세션을 찾지 못함")
	}
	signed, err := f.signer.SignConnectorReconnect(f.ctx, request)
	require(t, err)
	f.checkSignature(t, signed, f.session)
	f.exec(t, "UPDATE codename.agent_progress_checkpoints SET active_session_id=$3 WHERE org_id=$1 AND agent_id=$2",
		f.org.String(), f.agent.String(), newFixtureID(t).String())
	if _, err := f.signer.SignConnectorReconnect(f.ctx, request); err == nil {
		t.Fatal("이전 세션의 토큰 재전달 작업에 서명함")
	}
}

func (f *connectorSigningFixture) checkSignature(t *testing.T, raw []byte, session work.ID) {
	t.Helper()
	wire := new(workcodec.SignedEnvelope)
	require(t, workcodec.Decode(raw, wire))
	verified, err := workcodec.BindTunnelConnector(wire)
	require(t, err)
	body, err := workcodec.SigningInput(wire)
	require(t, err)
	public := f.signer.Key.PublicKey()
	action := verified.Action().(workcodec.TunnelConnectorAction)
	if !ed25519.Verify(public[:], body, wire.Signature) || verified.Target().AgentID != f.agent || action.Session != session {
		t.Fatal("에지 커넥터 서명이 승인된 대상이나 세션에 결속되지 않음")
	}
}
