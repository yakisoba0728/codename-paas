package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/gateway"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const cpKeyID = "cp-work"
const nodeKeyID = "node-report"

func uuid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func identity() *agentv1.Hello {
	return &agentv1.Hello{InstallationId: uuid(1), OrgId: uuid(2), AgentId: uuid(3),
		TargetId: uuid(4), TargetKind: agentv1.TargetKind_TARGET_KIND_SERVER,
		Roles: []agentv1.AgentRole{agentv1.AgentRole_AGENT_ROLE_EDGE}, EnrollmentGeneration: 1, TrustGeneration: 1}
}

type certs struct {
	root           *x509.Certificate
	roots          *x509.CertPool
	server, client tls.Certificate
}

func newPKI(t *testing.T) certs {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caBytes, err := x509.CreateCertificate(rand.Reader, root, root, caPub, caKey)
	must(t, err)
	root, err = x509.ParseCertificate(caBytes)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	server := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	nodeURI := &url.URL{Scheme: "urn", Opaque: "uuid:" + identity().AgentId}
	client := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		URIs: []*url.URL{nodeURI}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	return certs{root, roots, issue(t, root, caKey, server), issue(t, root, caKey, client)}
}

func issue(t *testing.T, root *x509.Certificate, caKey ed25519.PrivateKey, template *x509.Certificate) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	der, err := x509.CreateCertificate(rand.Reader, template, root, pub, caKey)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type inboxItem struct {
	scope gateway.Scope
	body  []byte
}

type commit struct {
	receipt *agentv1.WorkReceipt
	digest  [32]byte
}

type control struct {
	key              ed25519.PrivateKey
	node             ed25519.PublicKey
	cert             [32]byte
	work             chan *agentv1.SignedEnvelope
	inbox            chan inboxItem
	acks             chan *agentv1.ReceiptAck
	commits          chan *agentv1.WorkReceipt
	proofs           chan *agentv1.JournalProof
	opened           chan struct{}
	revoked          atomic.Bool
	revokeOnAccept   atomic.Bool
	lostBeforeCommit atomic.Bool
	lostAfterCommit  atomic.Bool
	instances        atomic.Int64
	invalid          atomic.Int64
	mu               sync.Mutex
	checkpoints      map[string]*agentv1.HelloResult
	activeSession    string
	instance         string
	head             [32]byte
	last             uint64
	reports          map[uint64]commit
	watermarks       map[string]uint64
}

func newControl(t *testing.T, pki certs) *control {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	return &control{
		key: key, node: pki.client.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey),
		cert: sha256.Sum256(pki.client.Certificate[0]),
		work: make(chan *agentv1.SignedEnvelope, 8), inbox: make(chan inboxItem, 8), acks: make(chan *agentv1.ReceiptAck, 8),
		commits: make(chan *agentv1.WorkReceipt, 64), proofs: make(chan *agentv1.JournalProof, 8),
		opened: make(chan struct{}, 8), checkpoints: make(map[string]*agentv1.HelloResult),
		reports: make(map[uint64]commit), watermarks: make(map[string]uint64),
	}
}

var errAuthority = errors.New("fixture authority rejected request")

func (c *control) Authenticate(_ context.Context, cert *x509.Certificate) (gateway.Peer, error) {
	if sha256.Sum256(cert.Raw) != c.cert || cert.URIs[0].Opaque != "uuid:"+identity().AgentId || c.revoked.Load() {
		return gateway.Peer{}, errAuthority
	}
	return gateway.Peer{Identity: identity(), Fingerprint: c.cert}, nil
}

func (c *control) Check(_ context.Context, _ gateway.Peer, _ string) error {
	if c.revoked.Load() {
		return errAuthority
	}
	return nil
}

func (c *control) CheckActiveSession(_ context.Context, _ gateway.Peer, session string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked.Load() || c.activeSession != session {
		return errAuthority
	}
	return nil
}

func (c *control) CloseSession(_ context.Context, _ gateway.Peer, session string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeSession == session {
		c.activeSession = ""
	}
	return nil
}

func (c *control) Checkpoint(_ context.Context, _ gateway.Peer, hello *agentv1.Hello, version uint32, capabilities []string) (*agentv1.HelloResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	mode := agentv1.ObservationMode_OBSERVATION_MODE_NORMAL
	if version == 0 {
		mode = agentv1.ObservationMode_OBSERVATION_MODE_OBSERVE_ONLY
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	reply := &agentv1.HelloResult{SessionId: uuid(100 + int(c.instances.Add(1))), ProtocolVersion: version, Capabilities: capabilities,
		AgentId: hello.AgentId, EnrollmentGeneration: 1, TrustGeneration: 1, PolicyGeneration: 1,
		SessionChallenge: challenge, ServerTime: workcodec.Timestamp(now), ObservationMode: mode,
		ExpectedJournalDigest: bytes.Clone(c.head[:]), ExpectedJournalCounter: c.last, LastReceiptSequence: c.last,
		ResourceWatermarks: c.resourceWatermarks(), CheckpointProof: &agentv1.CheckpointProof{
			ClientNonce: hello.ClientNonce, KeyId: cpKeyID, ExpiresAt: workcodec.Timestamp(now.Add(15 * time.Second)),
		}}
	signature, err := sign(c.key, reply)
	reply.CheckpointProof.Signature = signature
	c.checkpoints[reply.SessionId] = reply
	return reply, err
}

func (c *control) resourceWatermarks() []*agentv1.ResourceWatermark {
	var watermarks []*agentv1.ResourceWatermark
	for resource, generation := range c.watermarks {
		watermarks = append(watermarks, &agentv1.ResourceWatermark{ResourceId: resource, MaxGeneration: generation})
	}
	return watermarks
}

func (c *control) Confirm(_ context.Context, _ gateway.Peer, cp *agentv1.HelloResult, proof *agentv1.JournalProof) (agentv1.ObservationMode, error) {
	if !c.proofValid(cp, proof, proof.ReportProof) || !bytes.Equal(cp.SessionChallenge, proof.SessionChallenge) {
		return 0, errAuthority
	}
	c.proofs <- proof
	c.mu.Lock()
	defer c.mu.Unlock()
	if proof.HistoryRegression != nil {
		if !c.validRegression(cp, proof.HistoryRegression) {
			return 0, errAuthority
		}
		return workcodec.Diverged, nil
	}
	if c.instance == "" {
		c.instance = proof.JournalInstance
	}
	if c.instance != proof.JournalInstance || proof.ReportProof.JournalCounter < c.last ||
		(proof.ReportProof.JournalCounter == c.last && !bytes.Equal(proof.JournalDigest, c.head[:])) {
		return workcodec.Diverged, nil
	}
	if cp.ObservationMode == workcodec.Normal {
		if c.activeSession != "" && c.activeSession != cp.SessionId {
			c.revoked.Store(true)
			return 0, errAuthority
		}
		c.activeSession = cp.SessionId
	}
	return cp.ObservationMode, nil
}

func (c *control) validRegression(cp *agentv1.HelloResult, proof *agentv1.HistoryRegression) bool {
	input, err := workcodec.SigningInput(cp)
	digest := sha256.Sum256(input)
	if err != nil || !bytes.Equal(proof.HelloSigningDigest, digest[:]) {
		return false
	}
	pub := c.key.Public().(ed25519.PublicKey)
	if prior := proof.GetPreviousAck(); prior != nil {
		return prior.AgentId == cp.AgentId && prior.TrustGeneration == cp.TrustGeneration &&
			valid(pub, prior, prior.Signature) && (prior.CommittedReportSequence > cp.LastReceiptSequence ||
			greater(prior.ResourceWatermarks, cp.ResourceWatermarks))
	}
	if prior := proof.GetPreviousCheckpoint(); prior != nil {
		return prior.AgentId == cp.AgentId && prior.TrustGeneration == cp.TrustGeneration &&
			valid(pub, prior, prior.CheckpointProof.Signature) && (prior.LastReceiptSequence > cp.LastReceiptSequence ||
			greater(prior.ResourceWatermarks, cp.ResourceWatermarks))
	}
	return false
}

func greater(prior, now []*agentv1.ResourceWatermark) bool {
	current := make(map[string]uint64)
	for _, w := range now {
		current[w.ResourceId] = w.MaxGeneration
	}
	for _, w := range prior {
		if w.MaxGeneration > current[w.ResourceId] {
			return true
		}
	}
	return false
}

func (c *control) Lease(ctx context.Context, _ gateway.Peer, cp *agentv1.HelloResult, beat *agentv1.Heartbeat) (*agentv1.SessionLease, error) {
	if c.revoked.Load() || c.verifyHeartbeat(ctx, gateway.Scope{Session: cp.SessionId}, beat) != nil {
		return nil, errAuthority
	}
	now := time.Now()
	lease := &agentv1.SessionLease{SessionId: cp.SessionId, AgentId: cp.AgentId, Sequence: beat.Sequence,
		PolicyGeneration: cp.PolicyGeneration, EnrollmentGeneration: 1, TrustGeneration: 1, KeyId: cpKeyID,
		IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(30 * time.Second))}
	signature, err := sign(c.key, lease)
	lease.Signature = signature
	return lease, err
}

func (c *control) proofValid(cp *agentv1.HelloResult, message workcodec.Message, p *agentv1.ReportProof) bool {
	return cp != nil && p != nil && p.SessionId == cp.SessionId && p.AgentId == cp.AgentId &&
		p.KeyId == nodeKeyID && bytes.Equal(p.SessionChallenge, cp.SessionChallenge) && valid(c.node, message, p.Signature)
}

func (c *control) verifyHeartbeat(_ context.Context, scope gateway.Scope, h *agentv1.Heartbeat) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.proofValid(c.checkpoints[scope.Session], h, h.ReportProof) {
		return errAuthority
	}
	return nil
}

func (c *control) Observe(_ context.Context, scope gateway.Scope, report *agentv1.Observation) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.proofValid(c.checkpoints[scope.Session], report, report.ReportProof) {
		return errAuthority
	}
	return nil
}

func (c *control) Work(ctx context.Context, _ gateway.Scope) <-chan *agentv1.SignedEnvelope {
	select {
	case c.opened <- struct{}{}:
	case <-ctx.Done():
	}
	return c.work
}

func (c *control) Insert(ctx context.Context, scope gateway.Scope, body []byte) error {
	select {
	case c.inbox <- inboxItem{scope, bytes.Clone(body)}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *control) AwaitAck(ctx context.Context, _ gateway.Peer, scope gateway.Scope, sequence uint64) (*agentv1.ReceiptAck, error) {
	for {
		select {
		case ack := <-c.acks:
			if ack.SessionId == scope.Session && ack.CommittedReportSequence == sequence {
				return ack, nil
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *control) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-c.inbox:
			receipt := new(agentv1.WorkReceipt)
			if err := workcodec.Decode(item.body, receipt); err != nil {
				c.invalid.Add(1)
				continue
			}
			ack := c.commit(item.scope, receipt)
			if ack == nil {
				continue
			}
			select {
			case c.acks <- ack:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (c *control) commit(scope gateway.Scope, receipt *agentv1.WorkReceipt) *agentv1.ReceiptAck {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := c.checkpoints[scope.Session]
	if !c.proofValid(cp, receipt, receipt.ReportProof) {
		c.invalid.Add(1)
		return nil
	}
	counter := receipt.ReportProof.JournalCounter
	digest, err := workcodec.ReceiptDigest(receipt)
	if err != nil || counter != receipt.ReportProof.ReportSequence {
		c.invalid.Add(1)
		return nil
	}
	if receipt.ReceiptPhase == workcodec.Completed && c.lostBeforeCommit.Swap(false) {
		return nil
	}
	if err := c.advance(receipt, counter, digest); err != nil {
		c.invalid.Add(1)
		return nil
	}
	if receipt.ReceiptPhase == workcodec.Completed && c.lostAfterCommit.Swap(false) {
		return nil
	}
	return c.ack(cp, receipt, counter)
}

func (c *control) advance(receipt *agentv1.WorkReceipt, counter uint64, digest [32]byte) error {
	if previous, exists := c.reports[counter]; exists {
		if previous.digest != digest {
			return errAuthority
		}
		return nil
	}
	if counter != c.last+1 {
		return errAuthority
	}
	c.head = sha256.Sum256(append(bytes.Clone(c.head[:]), digest[:]...))
	c.last, c.reports[counter] = counter, commit{receipt, digest}
	if receipt.ReceiptPhase == workcodec.Accepted && c.revokeOnAccept.Load() {
		c.revoked.Store(true)
	}
	for _, resource := range receipt.ResourceIds {
		c.watermarks[resource] = max(c.watermarks[resource], receipt.ResourceGeneration)
	}
	c.commits <- receipt
	return nil
}

func (c *control) ack(cp *agentv1.HelloResult, r *agentv1.WorkReceipt, sequence uint64) *agentv1.ReceiptAck {
	ack := &agentv1.ReceiptAck{AgentId: r.AgentId, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
		TrustGeneration: 1, EnrollmentGeneration: 1, CommittedReportSequence: sequence, KeyId: cpKeyID,
		OperationId: r.OperationId, Step: r.Step, Sequence: r.Sequence, ReceiptPhase: r.ReceiptPhase,
		WorkDigest: r.WorkDigest, ResourceWatermarks: c.resourceWatermarks()}
	signature, err := sign(c.key, ack)
	if err != nil {
		return nil
	}
	ack.Signature = signature
	return ack
}

func sign(private ed25519.PrivateKey, message workcodec.Message) ([]byte, error) {
	input, err := workcodec.SigningInput(message)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(private, input), nil
}

func valid(public ed25519.PublicKey, message workcodec.Message, signature []byte) bool {
	input, err := workcodec.SigningInput(message)
	return err == nil && ed25519.Verify(public, input, signature)
}

type effect struct{ resource runtime.ResourceRef }

func (e effect) Kind() work.ActionKind         { return work.ActionRetireTunnelConnector }
func (e effect) Resource() runtime.ResourceRef { return e.resource }

type engine struct {
	runtime.RuntimeExecutor
	applied chan uint64
	// connectors, when set, adds that many connector observations to each
	// receipt, so a test can make a receipt as large as it needs.
	connectors int
}

func (e engine) Apply(_ context.Context, w runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	resource := w.Action().Resource()
	e.applied <- uint64(resource.Generation)
	receipt := runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: resource}
	for i := range e.connectors {
		receipt.TunnelConnectors = append(receipt.TunnelConnectors,
			runtime.TunnelConnectorObservation{ID: work.ID{byte(i >> 8), byte(i), 1}, Current: true})
	}
	return receipt, nil
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wait[T any](t *testing.T, events <-chan T) T {
	t.Helper()
	select {
	case v := <-events:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("event did not arrive")
	}
	var zero T
	return zero
}
