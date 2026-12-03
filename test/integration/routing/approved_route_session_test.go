//go:build integration

package routing_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/spool"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/gateway"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/testcontainers/testcontainers-go"
)

type routePKI struct {
	work         ed25519.PrivateKey
	root         []byte
	pool         *x509.CertPool
	server, node tls.Certificate
}

func routeCertificates(t *testing.T) routePKI {
	t.Helper()
	workPublic, signing, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	if len(workPublic) != ed25519.PublicKeySize {
		t.Fatal("작업 서명 키를 만들 수 없습니다.")
	}
	caPublic, caKey, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, caPublic, caKey)
	check(t, err)
	parsed, err := x509.ParseCertificate(ca)
	check(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	server := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	node := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		URIs: []*url.URL{{Scheme: "urn", Opaque: "uuid:" + edgeAgent}}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	return routePKI{signing, ca, pool, issueRouteCertificate(t, parsed, caKey, server), issueRouteCertificate(t, parsed, caKey, node)}
}

func issueRouteCertificate(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, source *x509.Certificate) tls.Certificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	der, err := x509.CreateCertificate(rand.Reader, source, ca, public, caKey)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type routeControl struct {
	db     *routeDatabase
	keys   routePKI
	mu     sync.Mutex
	active *agentwire.HelloResult
}

func routeIdentity() *agentwire.Hello {
	return &agentwire.Hello{InstallationId: edgeInstall, OrgId: edgeOrg, AgentId: edgeAgent, TargetId: edgeTarget,
		TargetKind: agentv1.TargetKind_TARGET_KIND_SERVER, Roles: []agentv1.AgentRole{agentv1.AgentRole_AGENT_ROLE_EDGE},
		EnrollmentGeneration: 1, TrustGeneration: 1}
}

func (c *routeControl) Authenticate(_ context.Context, cert *x509.Certificate) (gateway.Peer, error) {
	if !bytes.Equal(cert.Raw, c.keys.node.Certificate[0]) {
		return gateway.Peer{}, errcode.AGENT003
	}
	return gateway.Peer{Identity: routeIdentity(), Fingerprint: sha256.Sum256(cert.Raw), ExpiresAt: cert.NotAfter}, nil
}

func (c *routeControl) Check(_ context.Context, peer gateway.Peer) error {
	if peer.Fingerprint != sha256.Sum256(c.keys.node.Certificate[0]) || !time.Now().Before(peer.ExpiresAt) {
		return errcode.AGENT003
	}
	return nil
}

func (c *routeControl) Checkpoint(_ context.Context, _ gateway.Peer, hello *agentwire.Hello, version uint32, capabilities []string) (*agentwire.HelloResult, error) {
	if hello.JournalCounter != 0 {
		return nil, errcode.AGENT003
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	now := time.Now()
	out := &agentwire.HelloResult{AgentId: edgeAgent, SessionId: randomRouteID(c.db.t).String(), ProtocolVersion: version,
		Capabilities: capabilities, TrustGeneration: 1, EnrollmentGeneration: 1, PolicyGeneration: 1,
		ServerTime: workcodec.Timestamp(now), SessionChallenge: challenge, ObservationMode: agentwire.Normal,
		ExpectedJournalDigest: bytes.Clone(hello.JournalDigest), CheckpointProof: &agentv1.CheckpointProof{
			ClientNonce: hello.ClientNonce, KeyId: edgeKey, ExpiresAt: workcodec.Timestamp(now.Add(20 * time.Second)),
		}}
	var err error
	out.CheckpointProof.Signature, err = c.sign(out)
	return out, err
}

func (c *routeControl) Confirm(ctx context.Context, _ gateway.Peer, cp *agentwire.HelloResult, proof *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	if !c.validReport(cp, proof, proof.ReportProof) || !bytes.Equal(proof.JournalDigest, cp.ExpectedJournalDigest) {
		return 0, errcode.AGENT003
	}
	tx, err := c.db.signer.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err = tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", edgeOrg); err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO agent_progress_checkpoints (org_id,agent_id,enrollment_generation,trust_generation,
		journal_instance,counter,journal_digest,active_session_id,observed_at) VALUES ($1,$2,1,1,$3,0,$4,$5,now())
		ON CONFLICT (org_id,agent_id) DO UPDATE SET active_session_id=excluded.active_session_id`,
		edgeOrg, edgeAgent, proof.JournalInstance, proof.JournalDigest, cp.SessionId)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.active = workcodec.Clone(cp)
	c.mu.Unlock()
	return agentwire.Normal, nil
}

func (c *routeControl) Lease(_ context.Context, _ gateway.Peer, cp *agentwire.HelloResult, sequence uint64) (*agentwire.SessionLease, error) {
	now := time.Now()
	lease := &agentwire.SessionLease{SessionId: cp.SessionId, AgentId: cp.AgentId, Sequence: sequence, PolicyGeneration: cp.PolicyGeneration,
		EnrollmentGeneration: cp.EnrollmentGeneration, TrustGeneration: cp.TrustGeneration, KeyId: edgeKey,
		IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(20 * time.Second))}
	var err error
	lease.Signature, err = c.sign(lease)
	return lease, err
}

func (c *routeControl) Work(context.Context, gateway.Scope) <-chan *agentwire.SignedEnvelope {
	return nil
}

func (c *routeControl) Observe(context.Context, gateway.Scope, *agentwire.Observation) error {
	return errcode.AGENT003
}

func (c *routeControl) VerifyHeartbeat(_ context.Context, s gateway.Scope, beat *agentwire.Heartbeat) error {
	cp := c.session(s.Session)
	if cp == nil || !c.validReport(cp, beat, beat.ReportProof) {
		return errcode.AGENT003
	}
	return nil
}

func (c *routeControl) AwaitAck(ctx context.Context, s gateway.Scope, sequence uint64) (*agentwire.ReceiptAck, error) {
	cp := c.session(s.Session)
	if cp == nil {
		return nil, errcode.AGENT003
	}
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		ack, err := c.committedAck(ctx, cp, sequence)
		if !errors.Is(err, pgx.ErrNoRows) {
			return ack, err
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
		}
	}
	return nil, ctx.Err()
}

func (c *routeControl) committedAck(ctx context.Context, cp *agentwire.HelloResult, counter uint64) (*agentwire.ReceiptAck, error) {
	out := &agentwire.ReceiptAck{SessionId: cp.SessionId, AgentId: cp.AgentId, SessionChallenge: cp.SessionChallenge,
		TrustGeneration: cp.TrustGeneration, EnrollmentGeneration: cp.EnrollmentGeneration,
		KeyId: edgeKey, CommittedReportSequence: counter}
	var phase string
	err := c.db.admin.QueryRow(ctx, `SELECT operation_id::text,step_no,sequence_no::bigint,work_digest,phase
		FROM work_receipts WHERE org_id=$1 AND agent_id=$2 AND report_counter=$3`, edgeOrg, edgeAgent, counter).
		Scan(&out.OperationId, &out.Step, &out.Sequence, &out.WorkDigest, &phase)
	if err != nil {
		return nil, err
	}
	out.ReceiptPhase = map[string]agentv1.ReceiptPhase{"Accepted": workcodec.Accepted, "Completed": workcodec.Completed,
		"Rejected": workcodec.Rejected, "ResultUnknown": workcodec.ResultUnknown}[phase]
	out.Signature, err = c.sign(out)
	return out, err
}

func (c *routeControl) validReport(cp *agentwire.HelloResult, message agentwire.Message, proof *agentv1.ReportProof) bool {
	data, err := workcodec.SigningInput(message)
	return err == nil && proof != nil && proof.AgentId == edgeAgent && proof.SessionId == cp.SessionId && proof.KeyId == nodeKey &&
		bytes.Equal(proof.SessionChallenge, cp.SessionChallenge) && ed25519.Verify(c.keys.node.Leaf.PublicKey.(ed25519.PublicKey), data, proof.Signature)
}

func (c *routeControl) session(session string) *agentwire.HelloResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil && c.active.SessionId == session {
		return c.active
	}
	return nil
}

func (c *routeControl) verifySession(_ context.Context, org work.ID, ref ports.AgentSessionRef) (bootstrap.EdgeReportSession, error) {
	cp := c.session(ref.SessionID.String())
	if cp == nil || org != routeID(edgeOrg) || ref.AgentID != routeID(edgeAgent) || ref.TrustGeneration != 1 || ref.EnrollmentGeneration != 1 {
		return bootstrap.EdgeReportSession{}, errcode.AGENT003
	}
	return bootstrap.EdgeReportSession{
		Ref: ref, Target: routeID(edgeTarget), KeyID: nodeKey, Challenge: work.Digest(cp.SessionChallenge),
		PublicKey: c.keys.node.Leaf.PublicKey.(ed25519.PublicKey),
	}, nil
}

func (c *routeControl) sign(msg agentwire.Message) ([]byte, error) {
	body, err := workcodec.SigningInput(msg)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(c.keys.work, body), nil
}

const edgeLogEpoch = "00000000-0000-4000-8000-0000000000e6"

func (l *lab) startEdgeAgent(address, listener, storage, tunnelListener, tunnelStorage string, keys routePKI, issuer []byte) string {
	t := l.t
	t.Helper()
	dir := t.TempDir()
	binary := os.Getenv("CN_R5B_AGENT_BINARY")
	if binary == "" {
		t.Fatal("라우트 시험에서 빌드한 에이전트 바이너리가 필요합니다.")
	}
	runtime := writeRouteAgentConfig(t, dir, listener, storage, tunnelListener, tunnelStorage)
	logDirectory := filepath.Join(dir, "logs")

	registration := writeRouteAgentSession(t, dir, keys, issuer)
	agent := l.container("route-agent", "", testkit.OCIImage, []string{"--gateway", "https://" + address}, func(r *testcontainers.ContainerRequest) {
		r.Networks = nil
		r.Entrypoint = []string{"/agent"}
		r.User = strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
		r.Env = map[string]string{
			"CODENAME_AGENT_RUNTIME_CONFIG_JSON": runtime, "CODENAME_AGENT_EDGE_SESSION_FILE": registration,
			"SSL_CERT_FILE": filepath.Join(dir, "acme-ca.pem"),
		}
		r.HostConfigModifier = func(c *container.HostConfig) {
			c.NetworkMode = "host"
			c.Mounts = []mount.Mount{
				{Type: mount.TypeBind, Source: binary, Target: "/agent", ReadOnly: true},
				{Type: mount.TypeBind, Source: dir, Target: dir},
				{Type: mount.TypeBind, Source: storage, Target: storage},
				{Type: mount.TypeBind, Source: tunnelStorage, Target: tunnelStorage},
			}
		}
	})
	t.Cleanup(func() {
		if t.Failed() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			raw, _ := edgeLogs(ctx, agent)
			t.Logf("에이전트 로그: %s", raw)
		}
	})
	return logDirectory
}

func writeRouteAgentConfig(t *testing.T, dir, listener, storage, tunnelListener, tunnelStorage string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"role": "edge", "runtime": "docker", "installationId": edgeInstall, "targetId": edgeTarget, "agentId": edgeAgent,
		"journalPath": filepath.Join(dir, "journal.db"), "edge": map[string]any{
			"directory": storage, "listener": listener, "entryPoint": "public", "acmeResolver": "pebble", "probeTimeoutSeconds": 12,
			"tunnel": map[string]string{"directory": tunnelStorage, "listener": tunnelListener, "entryPoint": "tunnel"},
		},
	})
	check(t, err)
	return string(data)
}

func writeRouteAgentSession(t *testing.T, dir string, keys routePKI, issuer []byte) string {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(keys.node.PrivateKey)
	check(t, err)
	writeConfig(t, dir, "key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	writeConfig(t, dir, "node.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.node.Certificate[0]})))
	writeConfig(t, dir, "root.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.root})))
	writeConfig(t, dir, "acme-ca.pem", string(issuer))
	fingerprint := sha256.Sum256(keys.root)
	data, err := json.Marshal(map[string]any{
		"installationId": edgeInstall, "organizationId": edgeOrg, "agentId": edgeAgent, "targetId": edgeTarget,
		"enrollmentGeneration": 1, "trustGeneration": 1, "agentVersion": "0.3.0", "nodeKeyId": nodeKey, "workKeyId": edgeKey,
		"workPublicKey": hex.EncodeToString(keys.work.Public().(ed25519.PublicKey)), "gatewayCAFingerprint": hex.EncodeToString(fingerprint[:]),
		"certificateFile": filepath.Join(dir, "node.pem"), "privateKeyFile": filepath.Join(dir, "key.pem"), "gatewayCAFile": filepath.Join(dir, "root.pem"),
		"logSources": []map[string]any{{"epoch": edgeLogEpoch, "application": edgeApp, "service": edgeService, "kind": "runtime",
			"directory": filepath.Join(dir, "logs"), "maxBytes": spool.MinBytes,
			"localSocket": filepath.Join(dir, "logs", "input.sock")}},
	})
	check(t, err)
	writeConfig(t, dir, "session.json", string(data))
	return filepath.Join(dir, "session.json")
}
