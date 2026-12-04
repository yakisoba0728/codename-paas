//go:build integration

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

const (
	observationInstallation = "00000000-0000-4000-8000-000000000001"
	observationOrg          = "00000000-0000-4000-8000-00000000000a"
)

// observationLab is one cluster connector of the seed organization with the
// product gateway assembly in front of the PostgreSQL inbox.
type observationLab struct {
	t                       *testing.T
	ctx                     context.Context
	admin                   *pgx.Conn
	dsns                    map[string]string
	key                     ed25519.PrivateKey
	agent, target, session  work.ID
	fenced, other, unfenced work.ID
	inbox, worker           *postgres.Store
	scope                   model.TenantScope
	authority               *observationAuthority
	relay                   *observationRelay
	address                 string
	root                    *x509.Certificate
	rootDigest              work.Digest
	client                  tls.Certificate
}

// TestConnectorResourceObservations covers the connector report path the
// signer reads for the active revision: the gateway keeps the session and
// queues the report, the worker records it only for the connector that owns
// the fenced resource, and the signer can verify the stored node signature.
func TestConnectorResourceObservations(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	lab := newObservationLab(t, ctx, admin, dsns)

	stream, checkpoint := lab.open()
	first := time.Now().UTC().Add(-2 * time.Second).Truncate(time.Microsecond)
	revision := newFixtureID(t)
	lab.send(stream, lab.report(checkpoint, lab.fenced, revision, first, 1))
	lab.send(stream, lab.report(checkpoint, lab.unfenced, revision, first, 2))
	lab.heartbeat(stream, checkpoint, 1)
	lab.send(stream, lab.report(checkpoint, lab.other, revision, first, 3))
	lab.heartbeat(stream, checkpoint, 2)
	if lab.relay.observed.Load() != 0 {
		t.Fatal("the gateway relayed connector observations to the session relay")
	}
	lab.drain(nil)
	if lab.count(lab.fenced) != 1 || lab.count(lab.unfenced) != 0 || lab.count(lab.other) != 0 {
		t.Fatalf("recorded rows fenced=%d unfenced=%d other-target=%d", lab.count(lab.fenced), lab.count(lab.unfenced), lab.count(lab.other))
	}
	lab.assertSignerVerifies(lab.fenced, revision)

	next := newFixtureID(t)
	t.Run("LatestReportKeepsTheRow", func(t *testing.T) {
		lab.queue(lab.report(checkpoint, lab.fenced, next, first.Add(time.Second), 4), nil)
		lab.queue(lab.report(checkpoint, lab.fenced, revision, first.Add(-time.Second), 5), nil)
		lab.assertSignerVerifies(lab.fenced, next)
		var rows, sequence int
		lab.read(`SELECT count(*), max(observation_seq) FROM codename.resource_observations WHERE org_id=$1 AND agent_id=$2`,
			[]any{&rows, &sequence}, observationOrg, lab.agent.String())
		if rows != 1 || sequence != 1 {
			t.Fatalf("connector rows=%d sequence=%d after a newer and a late report", rows, sequence)
		}
	})
	t.Run("UnverifiedReportsAreNotRecorded", func(t *testing.T) {
		at := first.Add(2 * time.Second)
		_, stranger, err := ed25519.GenerateKey(rand.Reader)
		require(t, err)
		forged := lab.report(checkpoint, lab.fenced, newFixtureID(t), at, 6)
		lab.sign(forged, stranger)
		lab.queue(forged, errcode.AGENT003)

		wrongKey := lab.report(checkpoint, lab.fenced, newFixtureID(t), at, 7)
		wrongKey.ReportProof.KeyId = hex.EncodeToString(make([]byte, sha256.Size))
		lab.sign(wrongKey, lab.key)
		lab.queue(wrongKey, errcode.AGENT003)

		ahead := lab.report(checkpoint, lab.fenced, newFixtureID(t), at, 8)
		ahead.Resources[0].ResourceGeneration, ahead.ObservedGeneration = 3, 3
		lab.sign(ahead, lab.key)
		lab.queue(ahead, nil)

		otherSession := lab.report(checkpoint, lab.fenced, newFixtureID(t), at, 9)
		session := newFixtureID(t)
		challenge := work.SessionChallenge(session)
		otherSession.ReportProof.SessionId, otherSession.ReportProof.SessionChallenge = session.String(), challenge[:]
		lab.sign(otherSession, lab.key)
		lab.queue(otherSession, nil)

		withAuthority := func(change, restore string, report func() *agentwire.Observation) {
			t.Helper()
			lab.exec(change, lab.agent.String())
			lab.queue(report(), nil)
			lab.exec(restore, lab.agent.String())
		}
		withAuthority(`UPDATE codename.agents SET approved_roles='{workload}' WHERE id=$1`,
			`UPDATE codename.agents SET approved_roles='{cluster-connector}' WHERE id=$1`,
			func() *agentwire.Observation { return lab.report(checkpoint, lab.fenced, newFixtureID(t), at, 11) })
		lab.assertSignerVerifies(lab.fenced, next)
		if lab.count(lab.fenced) != 1 || lab.storedCounter(t) != 4 {
			t.Fatalf("an unverified report changed the stored observation: counter=%d", lab.storedCounter(t))
		}
	})
	t.Run("GatewayEndsSessionForAnotherKey", func(t *testing.T) {
		_, stranger, err := ed25519.GenerateKey(rand.Reader)
		require(t, err)
		forged := lab.report(checkpoint, lab.fenced, newFixtureID(t), time.Now().UTC(), 12)
		lab.sign(forged, stranger)
		lab.send(stream, forged)
		if frame, err := stream.Receive(); err == nil {
			t.Fatalf("the session survived a report signed by another key: %T", frame)
		}
		if queued := lab.pending(); queued != 0 {
			t.Fatalf("the gateway queued %d frames signed by another key", queued)
		}
	})
	t.Run("RevokedCertificateDoesNotRecordObservations", func(t *testing.T) {
		lab.exec(`UPDATE codename.agent_certificates SET revoked_at=now() WHERE agent_id=$1`, lab.agent.String())
		lab.queue(lab.report(checkpoint, lab.fenced, newFixtureID(t), first.Add(3*time.Second), 13), nil)
		if lab.count(lab.fenced) != 1 || lab.storedCounter(t) != 4 {
			t.Fatalf("a revoked certificate changed the stored observation: counter=%d", lab.storedCounter(t))
		}
	})
}

func newObservationLab(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string) *observationLab {
	t.Helper()
	lab := &observationLab{t: t, ctx: ctx, admin: admin, dsns: dsns, agent: newFixtureID(t), target: newFixtureID(t),
		session: newFixtureID(t), fenced: newFixtureID(t), other: newFixtureID(t), unfenced: newFixtureID(t),
		relay: new(observationRelay)}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	lab.key = key
	now := time.Now().UTC().Truncate(time.Second)
	rootDER, rootKey, err := pki.CreateRoot(now.Add(-time.Hour), 4*time.Hour)
	require(t, err)
	lab.root, err = x509.ParseCertificate(rootDER)
	require(t, err)
	lab.rootDigest = sha256.Sum256(rootDER)
	authority, err := pki.New(rootDER, rootKey)
	require(t, err)
	installation, org := mustID(t, observationInstallation), mustID(t, observationOrg)
	issued, _, err := authority.Issue(ports.PeerIdentity{InstallationID: installation, OrganizationID: org,
		AgentID: lab.agent, TargetID: lab.target}, 1, 1, [32]byte(public), now.Add(-time.Minute), now.Add(time.Hour))
	require(t, err)
	chain, err := x509.ParseCertificates(issued.ChainDER)
	require(t, err)
	lab.client = tls.Certificate{Certificate: [][]byte{chain[0].Raw, rootDER}, PrivateKey: key, Leaf: chain[0]}

	cluster, otherCluster, otherTarget := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	fingerprint := sha256.Sum256(public)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO codename.clusters (org_id,id,name,distribution) VALUES ($1,$2,'observed','k3s'),($1,$3,'neighbour','k3s')`,
			[]any{observationOrg, cluster.String(), otherCluster.String()}},
		{`INSERT INTO codename.targets (org_id,id,runtime,cluster_id) VALUES ($1,$2,'kubernetes',$3),($1,$4,'kubernetes',$5)`,
			[]any{observationOrg, lab.target.String(), cluster.String(), otherTarget.String(), otherCluster.String()}},
		{`INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
			enrollment_generation,trust_generation,approved_at) VALUES ($1,$2,$3,'{cluster-connector}',$4,$5,1,1,now())`,
			[]any{observationOrg, lab.agent.String(), lab.target.String(), fingerprint[:], []byte(public)}},
		{`INSERT INTO codename.agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,
			certificate_chain_der,issued_at,expires_at,activated_at) VALUES ($1,$2,$3,1,1,$4,$5,$6,now())`,
			[]any{observationOrg, lab.agent.String(), chain[0].SerialNumber.Bytes(), issued.ChainDER, chain[0].NotBefore, chain[0].NotAfter}},
		{`INSERT INTO codename.agent_progress_checkpoints (org_id,agent_id,enrollment_generation,trust_generation,
			journal_instance,counter,journal_digest,active_session_id,observed_at) VALUES ($1,$2,1,1,$3,0,sha256(''::bytea),$4,now())`,
			[]any{observationOrg, lab.agent.String(), newFixtureID(t).String(), lab.session.String()}},
		{`INSERT INTO codename.resource_fences (org_id,target_id,resource_id,resource_generation,fence_token,work_digest)
			VALUES ($1,$2,$3,2,1,sha256('fenced'::bytea)),($1,$4,$5,2,1,sha256('other'::bytea))`,
			[]any{observationOrg, lab.target.String(), lab.fenced.String(), otherTarget.String(), lab.other.String()}},
	} {
		lab.exec(statement.sql, statement.args...)
	}

	lab.inbox, err = postgres.Open(ctx, dsns["gateway"], postgres.Gateway, 1)
	require(t, err)
	t.Cleanup(lab.inbox.Close)
	lab.worker, err = postgres.OpenWorker(ctx, dsns["worker"], installation, 1, postgres.DefaultLeaseTTL)
	require(t, err)
	t.Cleanup(lab.worker.Close)
	subject, err := model.NewSubject(model.SubjectID(mustID(t, "00000000-0000-4000-8000-0000000000a1")), model.SubjectHuman)
	require(t, err)
	lab.scope, err = model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: org})
	require(t, err)
	lab.startGateway(rootDER, rootKey, installation)
	return lab
}

func (lab *observationLab) startGateway(rootDER []byte, rootKey ed25519.PrivateKey, installation work.ID) {
	lab.t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require(lab.t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: lab.root.NotBefore, NotAfter: lab.root.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, lab.root, public, rootKey)
	require(lab.t, err)
	pool := x509.NewCertPool()
	pool.AddCert(lab.root)
	lab.authority = &observationAuthority{fingerprint: sha256.Sum256(lab.client.Certificate[0]), session: lab.session,
		identity: &agentwire.Hello{InstallationId: observationInstallation, OrgId: observationOrg, AgentId: lab.agent.String(),
			TargetId: lab.target.String(), TargetKind: agentwire.ClusterTarget, Roles: []agentwire.AgentRole{agentwire.ClusterConnector},
			EnrollmentGeneration: 1, TrustGeneration: 1}}
	ctx, cancel := context.WithCancel(lab.ctx)
	service, err := bootstrap.StartGateway(ctx, bootstrap.GatewayConfig{DatabaseDSN: lab.dsns["gateway"], Installation: installation,
		ListenAddress: "127.0.0.1:0", TLS: tls.Certificate{Certificate: [][]byte{der, rootDER}, PrivateKey: key}, ClientCA: pool,
		Compatibility: agentwire.DockerCompatibility(), Actions: agentwire.DockerActions(),
	}, bootstrap.GatewayDependencies{Authority: lab.authority, Relay: lab.relay})
	if err != nil {
		cancel()
		lab.t.Fatal(err)
	}
	lab.t.Cleanup(func() {
		cancel()
		require(lab.t, service.Wait())
	})
	lab.address = "https://" + service.Address
}

// open starts a Normal connector session through the gateway.
func (lab *observationLab) open() (agentwire.Stream, *agentwire.HelloResult) {
	lab.t.Helper()
	client, err := agentwire.NewClient(lab.address, lab.root, lab.rootDigest, lab.client)
	require(lab.t, err)
	lab.t.Cleanup(client.CloseIdleConnections)
	stream := client.Open(lab.ctx)
	lab.t.Cleanup(func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() })
	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require(lab.t, err)
	hello := &agentwire.Hello{InstallationId: lab.authority.identity.InstallationId, OrgId: lab.authority.identity.OrgId,
		AgentId: lab.authority.identity.AgentId, TargetId: lab.authority.identity.TargetId, TargetKind: agentwire.ClusterTarget,
		Roles: lab.authority.identity.Roles, AgentVersion: "0.1.0", EnrollmentGeneration: 1, TrustGeneration: 1, ClientNonce: nonce,
		JournalInstance: newFixtureID(lab.t).String(), JournalDigest: make([]byte, sha256.Size),
		ProtocolVersion: 1, MinProtocolVersion: 1, JournalSchemaVersion: 1}
	require(lab.t, stream.Send(hello))
	frame, err := stream.Receive()
	require(lab.t, err)
	checkpoint, ok := frame.(*agentwire.HelloResult)
	if !ok {
		lab.t.Fatalf("gateway answered the connector hello with %T", frame)
	}
	require(lab.t, stream.Send(&agentwire.JournalProof{JournalInstance: hello.JournalInstance, JournalDigest: hello.JournalDigest,
		SessionChallenge: checkpoint.SessionChallenge, ReportProof: &agentwire.ReportProof{AgentId: hello.AgentId,
			SessionId: checkpoint.SessionId, SessionChallenge: checkpoint.SessionChallenge, KeyId: lab.keyID()}}))
	return stream, checkpoint
}

func (lab *observationLab) keyID() string {
	digest := sha256.Sum256(lab.key.Public().(ed25519.PublicKey))
	return hex.EncodeToString(digest[:])
}

func (lab *observationLab) report(checkpoint *agentwire.HelloResult, resource, revision work.ID, at time.Time, sequence uint64) *agentwire.Observation {
	lab.t.Helper()
	report := agentwire.RuntimeObservation(runtime.ResourceRef{ID: resource, Generation: 2},
		runtime.Observation{Ready: true, RevisionID: revision, ObservedAt: at, Conditions: []work.ResourceCondition{work.ResourceReady}},
		runtime.AppliedResource{Generation: 2, RevisionID: revision, OperationID: newFixtureID(lab.t), Step: 2, WorkDigest: work.Digest{2}})
	report.Sequence = sequence
	report.ReportProof = &agentwire.ReportProof{AgentId: lab.agent.String(), SessionId: checkpoint.SessionId,
		SessionChallenge: checkpoint.SessionChallenge, KeyId: lab.keyID(), JournalCounter: sequence, ReportSequence: sequence}
	lab.sign(report, lab.key)
	return report
}

func (lab *observationLab) sign(report *agentwire.Observation, key ed25519.PrivateKey) {
	lab.t.Helper()
	input, err := agentwire.SigningInput(report)
	require(lab.t, err)
	report.ReportProof.Signature = ed25519.Sign(key, input)
}

func (lab *observationLab) send(stream agentwire.Stream, report *agentwire.Observation) {
	lab.t.Helper()
	require(lab.t, stream.Send(report))
}

// heartbeat proves the session outlived every frame sent before it: the gateway
// handles frames in order and ends the stream instead of answering a denied one.
func (lab *observationLab) heartbeat(stream agentwire.Stream, checkpoint *agentwire.HelloResult, sequence uint64) {
	lab.t.Helper()
	require(lab.t, stream.Send(&agentwire.Heartbeat{SessionId: checkpoint.SessionId, Sequence: sequence, TrustGeneration: 1,
		EnrollmentGeneration: 1, SentAt: agentwire.Timestamp(time.Now()), Writable: true}))
	frame, err := stream.Receive()
	if err != nil {
		lab.t.Fatalf("the connector session ended after its resource observations: %v", err)
	}
	if lease, ok := frame.(*agentwire.SessionLease); !ok || lease.Sequence != sequence {
		lab.t.Fatalf("heartbeat %d answered with %T", sequence, frame)
	}
}

// queue places a report in the inbox as the gateway login would and processes it.
func (lab *observationLab) queue(report *agentwire.Observation, want error) {
	lab.t.Helper()
	frame, err := agentwire.ResourceObservationFrame(report)
	require(lab.t, err)
	require(lab.t, lab.inbox.InsertReceipt(lab.ctx, lab.scope.Ref().OrganizationID, frame))
	lab.drain(want)
}

// drain runs the worker's receipt processor over every pending frame.
func (lab *observationLab) drain(want error) {
	lab.t.Helper()
	processor := operations.ReceiptProcessor{Inbox: lab.worker, Verifier: unexpectedReceipt{lab.t},
		Inventory: func(ctx context.Context, tx ports.TenantTx, frame []byte) (bool, error) {
			handled, err := bootstrap.ProcessRuntimeReportFrame(ctx, tx, frame)
			if !handled || !errors.Is(err, want) {
				lab.t.Errorf("runtime report handled=%v error=%v, want %v", handled, err, want)
			}
			return handled, err
		}}
	for {
		processed, err := processor.Process(lab.ctx, lab.scope)
		require(lab.t, err)
		if !processed {
			break
		}
	}
	if lab.t.Failed() {
		lab.t.FailNow()
	}
}

func (lab *observationLab) pending() int {
	lab.t.Helper()
	var pending int
	lab.read(`SELECT count(*) FROM codename.receipt_inbox WHERE org_id=$1 AND processed_at IS NULL`, []any{&pending}, observationOrg)
	return pending
}

func (lab *observationLab) count(resource work.ID) int {
	lab.t.Helper()
	var rows int
	lab.read(`SELECT count(*) FROM codename.resource_observations WHERE org_id=$1 AND observation->>'resource_id'=$2`,
		[]any{&rows}, observationOrg, resource.String())
	return rows
}

func (lab *observationLab) storedCounter(t *testing.T) int {
	t.Helper()
	var counter int
	lab.read(`SELECT report_counter FROM codename.resource_observations WHERE org_id=$1 AND agent_id=$2`,
		[]any{&counter}, observationOrg, lab.agent.String())
	return counter
}

// assertSignerVerifies reads the stored report through the signer login and
// checks the node signature over the stored signing input, as the signer must
// before it uses the observed revision.
func (lab *observationLab) assertSignerVerifies(resource, revision work.ID) {
	lab.t.Helper()
	conn := connect(lab.t, lab.ctx, lab.dsns["signer"])
	defer func() { require(lab.t, conn.Close(lab.ctx)) }()
	tx, err := conn.Begin(lab.ctx)
	require(lab.t, err)
	defer func() { _ = tx.Rollback(lab.ctx) }()
	_, err = tx.Exec(lab.ctx, "SET LOCAL ROLE codename_signer")
	require(lab.t, err)
	_, err = tx.Exec(lab.ctx, "SELECT set_config('app.org_id', $1, true)", observationOrg)
	require(lab.t, err)
	var input, signature []byte
	var keyID, observed string
	var digestMatches bool
	require(lab.t, tx.QueryRow(lab.ctx, `SELECT report_signing_bytes, report_signature, report_key_id,
		report_digest = sha256(report_signing_bytes), observation->>'revision_id'
		FROM resource_observations WHERE org_id=$1 AND target_id=$2 AND agent_id=$3 AND observation->>'resource_id'=$4`,
		observationOrg, lab.target.String(), lab.agent.String(), resource.String()).Scan(&input, &signature, &keyID, &digestMatches, &observed))
	if !digestMatches || keyID != lab.keyID() || observed != revision.String() ||
		!ed25519.Verify(lab.key.Public().(ed25519.PublicKey), input, signature) {
		lab.t.Fatalf("signer cannot verify the stored report: digest=%v key=%s revision=%s", digestMatches, keyID, observed)
	}
	decoded, err := agentwire.DecodeCommittedObservation(input, signature)
	require(lab.t, err)
	if len(decoded.Resources) != 1 || decoded.Resources[0].ResourceId != resource.String() ||
		decoded.Resources[0].RevisionId != revision.String() || decoded.ReportProof.AgentId != lab.agent.String() {
		lab.t.Fatal("the signed input names another resource, revision or agent than the stored projection")
	}
}

func (lab *observationLab) exec(sql string, args ...any) {
	lab.t.Helper()
	_, err := lab.admin.Exec(lab.ctx, sql, args...)
	require(lab.t, err)
}

func (lab *observationLab) read(sql string, into []any, args ...any) {
	lab.t.Helper()
	require(lab.t, lab.admin.QueryRow(lab.ctx, sql, args...).Scan(into...))
}

func mustID(t *testing.T, value string) work.ID {
	t.Helper()
	id, err := work.ParseID(value)
	require(t, err)
	return id
}

// observationAuthority stands in for the signer's session authority, which
// accepts cluster connectors only once Kubernetes issuance lands.
type observationAuthority struct {
	identity    *agentwire.Hello
	fingerprint work.Digest
	session     work.ID
}

func (a *observationAuthority) Authenticate(_ context.Context, cert *x509.Certificate) (gateway.Peer, error) {
	if sha256.Sum256(cert.Raw) != a.fingerprint {
		return gateway.Peer{}, agentwire.Denied()
	}
	return gateway.Peer{Identity: a.identity, Fingerprint: a.fingerprint}, nil
}

func (a *observationAuthority) Checkpoint(_ context.Context, _ gateway.Peer, hello *agentwire.Hello, version uint32, capabilities []string) (*agentwire.HelloResult, error) {
	challenge := work.SessionChallenge(a.session)
	return &agentwire.HelloResult{SessionId: a.session.String(), AgentId: hello.AgentId, ProtocolVersion: version,
		Capabilities: capabilities, EnrollmentGeneration: 1, TrustGeneration: 1, PolicyGeneration: 1,
		SessionChallenge: challenge[:], ObservationMode: agentwire.Normal}, nil
}

func (a *observationAuthority) Confirm(context.Context, gateway.Peer, *agentwire.HelloResult, *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	return agentwire.Normal, nil
}

func (a *observationAuthority) Check(context.Context, gateway.Peer, string) error { return nil }

func (a *observationAuthority) CheckActiveSession(context.Context, gateway.Peer, string) error {
	return nil
}

func (a *observationAuthority) CloseSession(context.Context, gateway.Peer, string) error {
	return nil
}

func (a *observationAuthority) Lease(_ context.Context, _ gateway.Peer, checkpoint *agentwire.HelloResult, heartbeat *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	return &agentwire.SessionLease{SessionId: checkpoint.SessionId, Sequence: heartbeat.Sequence,
		ExpiresAt: agentwire.Timestamp(time.Now().Add(time.Minute))}, nil
}

func (a *observationAuthority) AwaitAck(context.Context, gateway.Peer, gateway.Scope, uint64) (*agentwire.ReceiptAck, error) {
	return nil, agentwire.Denied()
}

// observationRelay denies observations like the product session relay does.
type observationRelay struct{ observed atomic.Int64 }

func (*observationRelay) Work(context.Context, gateway.Scope) <-chan *agentwire.SignedEnvelope {
	return nil
}

func (r *observationRelay) Observe(context.Context, gateway.Scope, *agentwire.Observation) error {
	r.observed.Add(1)
	return agentwire.Denied()
}

type unexpectedReceipt struct{ t *testing.T }

func (u unexpectedReceipt) VerifyReceipt(context.Context, ports.ID, []byte) (operations.VerifiedReceipt, error) {
	u.t.Error("a runtime report reached the work receipt verifier")
	return operations.VerifiedReceipt{}, errcode.AGENT003
}
