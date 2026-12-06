package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const gatewayLeaseTTL = 25 * time.Second

type GatewaySessionSigner struct {
	Store         *postgres.Store
	Installation  work.ID
	Key           signer.SigningKey
	Compatibility agentwire.Compatibility
	buckets       [64]gatewaySessionBucket
	retryVersions *heldRetryHellos
}

type gatewayAgent struct{ org, agent work.ID }
type gatewaySessionBucket struct {
	sync.Mutex
	nodes map[gatewayAgent]gatewaySignerState
}
type gatewaySignerState struct {
	pending, active gatewaySession
}
type gatewaySession struct {
	node     postgres.GatewayNode
	public   ed25519.PublicKey
	offer    *agentwire.HelloResult
	instance work.ID
	counter  uint64
	digest   work.Digest
	schema   uint32
	keyID    string
	mode     agentwire.ObservationMode
	sequence uint64
	until    time.Time
}

func (s *GatewaySessionSigner) Call(ctx context.Context, req cpipc.GatewaySessionRequest) (cpipc.GatewaySessionResult, error) {
	leaf, err := pki.ReadNodeLeaf(req.Leaf)
	if err != nil || s.Store == nil || s.Key == nil || leaf.Peer.InstallationID != s.Installation {
		return cpipc.GatewaySessionResult{}, cpipc.ErrDenied
	}
	node := postgres.GatewayNode{Peer: leaf.Peer, Enrollment: leaf.Enrollment, Generation: leaf.Generation,
		Serial: leaf.Serial, Leaf: req.Leaf, IdentityDigest: sha256.Sum256(leaf.PublicKey)}
	bucket, name := s.bucket(node.Peer.OrganizationID, node.Peer.AgentID)
	bucket.Lock()
	defer bucket.Unlock()
	state := bucket.nodes[name]
	var result cpipc.GatewaySessionResult
	err = s.Store.InGatewaySession(ctx, node, func(tx *postgres.GatewaySessionTx) error {
		var err error
		result, err = s.apply(ctx, tx, node, leaf.PublicKey, req, &state)
		return err
	})
	if err != nil {
		return cpipc.GatewaySessionResult{}, gatewaySignerError(err)
	}
	if bucket.nodes == nil {
		bucket.nodes = make(map[gatewayAgent]gatewaySignerState)
	}
	bucket.nodes[name] = state
	if req.Action == "confirm" && agentwire.ObservationMode(result.Mode) == agentwire.Normal {
		s.retryVersions.confirm(node.Peer.OrganizationID, node.Peer.AgentID, req.Session)
	}
	return result, nil
}

func (s *GatewaySessionSigner) bucket(org, agent work.ID) (*gatewaySessionBucket, gatewayAgent) {
	return &s.buckets[int(agent[15])%len(s.buckets)], gatewayAgent{org, agent}
}

func (s *GatewaySessionSigner) apply(ctx context.Context, tx *postgres.GatewaySessionTx, node postgres.GatewayNode,
	public ed25519.PublicKey, req cpipc.GatewaySessionRequest, state *gatewaySignerState,
) (cpipc.GatewaySessionResult, error) {
	switch req.Action {
	case "check":
		if req.Session != (work.ID{}) && !state.active.valid(node, tx.State, req.Session) {
			return cpipc.GatewaySessionResult{}, errcode.AGENT003
		}
		return cpipc.GatewaySessionResult{}, nil
	case "authenticate":
		return gatewayAuthentication(ctx, tx, node)
	case "check-active":
		return cpipc.GatewaySessionResult{}, tx.SessionLedger().CheckActiveSession(ctx, req.Session)
	case "close":
		return cpipc.GatewaySessionResult{}, tx.SessionLedger().CloseSession(ctx, req.Session)
	case "offer":
		return s.offer(ctx, tx, node, public, req.Frame, state)
	case "confirm":
		return s.confirm(ctx, tx, node, req, state)
	case "lease", "ack":
		active := &state.active
		if !active.valid(node, tx.State, req.Session) {
			return cpipc.GatewaySessionResult{}, errcode.AGENT003
		}
		if req.Action == "lease" {
			if err := tx.SessionLedger().CheckActiveSession(ctx, req.Session); err != nil {
				return cpipc.GatewaySessionResult{}, err
			}
			return s.lease(ctx, tx, active, req.Frame)
		}
		return s.ack(ctx, tx, active, req.Sequence)
	default:
		return cpipc.GatewaySessionResult{}, errcode.AGENT003
	}
}

func gatewayAuthentication(ctx context.Context, tx *postgres.GatewaySessionTx, node postgres.GatewayNode) (cpipc.GatewaySessionResult, error) {
	hello, err := authoritativeNodeHello(node, tx.State)
	out, err := gatewayFrame(hello, err)
	if err != nil || !tx.State.CurrentCertificate || tx.State.Active == (work.ID{}) {
		return out, err
	}
	overlap, err := gatewayOverlap(ctx, tx, node)
	if err != nil || !time.Now().Before(overlap.ExpiresAt) {
		return out, err
	}
	certs, err := x509.ParseCertificates(overlap.Chain)
	if err != nil || len(certs) == 0 {
		return cpipc.GatewaySessionResult{}, cpipc.ErrDenied
	}
	out.Replaces, out.RenewalCommitted, out.RenewalOverlapUntil = sha256.Sum256(certs[0].Raw), true, overlap.ExpiresAt
	return out, nil
}

func gatewayOverlap(ctx context.Context, tx *postgres.GatewaySessionTx, node postgres.GatewayNode) (postgres.AgentCertificateRow, error) {
	return tx.SessionLedger().OverlappingCertificate(ctx, postgres.AgentIdentityRow{
		Trust: uint64(node.Generation), Enrollment: uint64(node.Enrollment),
	})
}

func authoritativeNodeHello(n postgres.GatewayNode, state postgres.GatewayNodeState) (*agentwire.Hello, error) {
	h := &agentwire.Hello{InstallationId: n.Peer.InstallationID.String(), OrgId: n.Peer.OrganizationID.String(),
		AgentId: n.Peer.AgentID.String(), TargetId: n.Peer.TargetID.String(), EnrollmentGeneration: uint64(n.Enrollment), TrustGeneration: uint64(n.Generation)}
	return h, agentwire.SetNodeRoles(h, state.Runtime, state.Roles)
}

func gatewayFrame(frame agentwire.Message, err error) (cpipc.GatewaySessionResult, error) {
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	raw, err := agentwire.Encode(frame)
	return cpipc.GatewaySessionResult{Frame: raw}, err
}

func (s *GatewaySessionSigner) offer(ctx context.Context, tx *postgres.GatewaySessionTx, node postgres.GatewayNode,
	public ed25519.PublicKey, raw []byte, state *gatewaySignerState,
) (cpipc.GatewaySessionResult, error) {
	hello, err := checkedGatewayHello(node, tx.State, raw)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	version, caps, compatible := s.Compatibility.Negotiate(hello)
	mode := gatewayHelloMode(hello, tx.State.Head, compatible)
	now := time.Now()
	until := minTime(now.Add(gatewayLeaseTTL), tx.State.Expires)
	key, err := s.workKey(ctx, tx, now, until)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	nonce, err := (id.Random{}).New()
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	var challenge work.Digest
	if _, err := rand.Read(challenge[:]); err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	marks, err := gatewayWatermarks(ctx, tx)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	cp := &agentwire.HelloResult{AgentId: hello.AgentId, SessionId: nonce.String(), ProtocolVersion: version, Capabilities: caps,
		TrustGeneration: hello.TrustGeneration, EnrollmentGeneration: hello.EnrollmentGeneration, PolicyGeneration: uint64(tx.State.Policy),
		ServerTime: agentwire.Timestamp(now), ObservationMode: mode, SessionChallenge: challenge[:],
		ExpectedJournalCounter: tx.State.Head.Counter, ExpectedJournalDigest: tx.State.Head.Digest[:], LastReceiptSequence: tx.State.Head.Counter,
		ResourceWatermarks: marks, CheckpointProof: &agentwire.CheckpointProof{ClientNonce: hello.ClientNonce, KeyId: key, ExpiresAt: agentwire.Timestamp(until)}}
	cp.CheckpointProof.Signature, err = s.sign(cp)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	instance, _ := work.ParseID(hello.JournalInstance)
	state.pending = gatewaySession{node: node, public: public, offer: cp, instance: instance, counter: hello.JournalCounter,
		digest: work.Digest(hello.JournalDigest), schema: hello.JournalSchemaVersion, mode: mode, until: until}
	if mode == agentwire.Normal {
		s.retryVersions.offer(node.Peer.OrganizationID, node.Peer.AgentID, nonce, hello.AgentVersion, caps)
	}
	return gatewayFrame(cp, nil)
}

func checkedGatewayHello(node postgres.GatewayNode, db postgres.GatewayNodeState, raw []byte) (*agentwire.Hello, error) {
	h := new(agentwire.Hello)
	want, err := authoritativeNodeHello(node, db)
	if err != nil || agentwire.Decode(raw, h) != nil || len(h.ClientNonce) != 32 || len(h.JournalDigest) != 32 {
		return nil, errcode.AGENT003
	}
	instance, err := work.ParseID(h.JournalInstance)
	if err != nil || instance == (work.ID{}) || !gateway.SameIdentity(want, h) {
		return nil, errcode.AGENT003
	}
	return h, nil
}

func gatewayHelloMode(h *agentwire.Hello, head ports.JournalCheckpoint, compatible bool) agentwire.ObservationMode {
	if (head.Instance == (work.ID{}) && h.JournalCounter != 0) || (head.Instance != (work.ID{}) && h.JournalInstance != head.Instance.String()) ||
		h.JournalCounter < head.Counter || (h.JournalCounter == head.Counter && !bytes.Equal(h.JournalDigest, head.Digest[:])) {
		return agentwire.Diverged
	}
	if compatible {
		return agentwire.Normal
	}
	return agentwire.ObserveOnly
}

func (s *GatewaySessionSigner) confirm(ctx context.Context, tx *postgres.GatewaySessionTx, node postgres.GatewayNode,
	req cpipc.GatewaySessionRequest, state *gatewaySignerState,
) (cpipc.GatewaySessionResult, error) {
	p := state.pending
	proof := new(agentwire.JournalProof)
	if !p.matches(node, tx.State, req.Session) || agentwire.Decode(req.Frame, proof) != nil ||
		!p.verifyReport(proof, proof.ReportProof, "") || !bytes.Equal(proof.SessionChallenge, p.offer.SessionChallenge) ||
		proof.JournalInstance != p.instance.String() || proof.ReportProof.JournalCounter != p.counter ||
		proof.ReportProof.ReportSequence != 0 || !bytes.Equal(proof.JournalDigest, p.digest[:]) {
		return cpipc.GatewaySessionResult{}, errcode.AGENT003
	}
	state.pending = gatewaySession{}
	if proof.HistoryRegression != nil || p.mode == agentwire.Diverged {
		return cpipc.GatewaySessionResult{Mode: int32(agentwire.Diverged)}, nil
	}
	if p.mode != agentwire.Normal {
		return cpipc.GatewaySessionResult{Mode: int32(p.mode)}, nil
	}
	if !allowsOrdinaryConfirmation(tx.State.CurrentCertificate, req.Session) ||
		tx.State.Head.Counter != p.offer.ExpectedJournalCounter || !bytes.Equal(tx.State.Head.Digest[:], p.offer.ExpectedJournalDigest) {
		return cpipc.GatewaySessionResult{}, errcode.AGENT003
	}
	admitted, err := confirmGatewaySession(ctx, tx, node, req, p)
	if err != nil || !admitted {
		return cpipc.GatewaySessionResult{}, err
	}
	p.keyID = proof.ReportProof.KeyId
	state.active = p
	return cpipc.GatewaySessionResult{Mode: int32(p.mode)}, nil
}

func confirmGatewaySession(ctx context.Context, tx *postgres.GatewaySessionTx, node postgres.GatewayNode,
	req cpipc.GatewaySessionRequest, pending gatewaySession,
) (bool, error) {
	overlap, err := gatewayOverlap(ctx, tx, node)
	if err != nil {
		return false, err
	}
	ref := ports.IdentityQuarantineRef{InstallationID: node.Peer.InstallationID, OrganizationID: node.Peer.OrganizationID,
		AgentID: node.Peer.AgentID, EnrollmentGeneration: node.Enrollment, TrustGeneration: node.Generation}
	ledger := tx.SessionLedger()
	admitted, err := ledger.AdmitSession(ctx, ref, req.Session,
		ports.IdentityConnection{CertificateFingerprint: node.Peer.CertificateDigest, Address: req.RemoteAddress}, overlap.ExpiresAt)
	if err != nil || !admitted {
		return false, err
	}
	if err := tx.Confirm(ctx, req.Session, pending.instance, pending.schema,
		slices.Contains(pending.offer.Capabilities, agentwire.EdgeRouteBindingCapability)); err != nil {
		return false, err
	}
	return true, ledger.OpenSession(ctx, req.Session, req.RemoteAddress)
}

func (p gatewaySession) matches(node postgres.GatewayNode, state postgres.GatewayNodeState, session work.ID) bool {
	return p.offer != nil && session != (work.ID{}) && session.String() == p.offer.SessionId &&
		p.node.Peer == node.Peer && p.node.Enrollment == node.Enrollment && p.node.Generation == node.Generation &&
		uint64(state.Policy) == p.offer.PolicyGeneration && time.Now().Before(p.until)
}

func (p gatewaySession) valid(node postgres.GatewayNode, state postgres.GatewayNodeState, session work.ID) bool {
	return state.CurrentCertificate && p.matches(node, state, session) && state.Active == session && p.mode == agentwire.Normal
}

func (p gatewaySession) verifyReport(message agentwire.Message, proof *agentwire.ReportProof, keyID string) bool {
	if proof == nil || proof.AgentId != p.offer.AgentId || proof.SessionId != p.offer.SessionId || proof.KeyId == "" ||
		(keyID != "" && proof.KeyId != keyID) || !bytes.Equal(proof.SessionChallenge, p.offer.SessionChallenge) {
		return false
	}
	body, err := agentwire.SigningInput(message)
	return err == nil && ed25519.Verify(p.public, body, proof.Signature)
}

func (s *GatewaySessionSigner) lease(ctx context.Context, tx *postgres.GatewaySessionTx, p *gatewaySession, raw []byte) (cpipc.GatewaySessionResult, error) {
	beat := new(agentwire.Heartbeat)
	if agentwire.Decode(raw, beat) != nil || !p.verifyReport(beat, beat.ReportProof, p.keyID) ||
		!beat.Writable || beat.SessionId != p.offer.SessionId || beat.TrustGeneration != p.offer.TrustGeneration ||
		beat.EnrollmentGeneration != p.offer.EnrollmentGeneration || beat.Sequence <= p.sequence || beat.SentAt.CheckValid() != nil ||
		beat.ReportProof.ReportSequence != beat.Sequence || beat.ReportProof.JournalCounter != tx.State.Head.Counter ||
		tx.State.Head.Counter < p.counter || (tx.State.Head.Counter == p.counter && tx.State.Head.Digest != p.digest) {
		return cpipc.GatewaySessionResult{}, errcode.AGENT003
	}
	now := time.Now()
	until := minTime(now.Add(gatewayLeaseTTL), tx.State.Expires)
	key, err := s.workKey(ctx, tx, now, until)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	frame := &agentwire.SessionLease{AgentId: p.offer.AgentId, SessionId: p.offer.SessionId, Sequence: beat.Sequence,
		TrustGeneration: p.offer.TrustGeneration, EnrollmentGeneration: p.offer.EnrollmentGeneration, PolicyGeneration: p.offer.PolicyGeneration,
		IssuedAt: agentwire.Timestamp(now), ExpiresAt: agentwire.Timestamp(until), KeyId: key}
	marks, err := heartbeatObservationWatermarks(beat)
	if err != nil {
		return cpipc.GatewaySessionResult{}, errcode.AGENT003
	}
	if err := tx.RecordObservationWatermarks(ctx, beat.Sequence, marks, until); err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	if err := tx.SessionLedger().RecordJournalProof(ctx, tx.State.Active, beat.TrustGeneration, beat.EnrollmentGeneration, beat.ReportProof.JournalCounter); err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	frame.Signature, err = s.sign(frame)
	p.sequence, p.until = beat.Sequence, until
	return gatewayFrame(frame, err)
}

func (s *GatewaySessionSigner) ack(ctx context.Context, tx *postgres.GatewaySessionTx, p *gatewaySession, sequence uint64) (cpipc.GatewaySessionResult, error) {
	receipt, err := tx.Ack(ctx, sequence)
	if errors.Is(err, errcode.RES001) {
		return cpipc.GatewaySessionResult{Pending: true}, nil
	}
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	now := time.Now()
	key, err := s.workKey(ctx, tx, now, now)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	watermarks, err := gatewayWatermarks(ctx, tx)
	if err != nil {
		return cpipc.GatewaySessionResult{}, err
	}
	ack := &agentwire.ReceiptAck{SessionId: p.offer.SessionId, AgentId: p.offer.AgentId, SessionChallenge: p.offer.SessionChallenge,
		TrustGeneration: p.offer.TrustGeneration, EnrollmentGeneration: p.offer.EnrollmentGeneration, CommittedReportSequence: sequence,
		KeyId: key, OperationId: receipt.Operation.String(), Step: receipt.Step, Sequence: receipt.Sequence, WorkDigest: receipt.Digest[:],
		ReceiptPhase: agentwire.ReceiptPhaseFromDB(receipt.Phase), ResourceWatermarks: watermarks}
	ack.Signature, err = s.sign(ack)
	return gatewayFrame(ack, err)
}

func (s *GatewaySessionSigner) Report(ctx context.Context, request ports.RouteReportSessionRequest) (ports.RouteReportSession, error) {
	ref := request.Session
	bucket, name := s.bucket(request.Organization, ref.AgentID)
	bucket.Lock()
	defer bucket.Unlock()
	p := bucket.nodes[name].active
	if p.offer == nil || ref.TrustGeneration != p.node.Generation || ref.EnrollmentGeneration != p.node.Enrollment {
		return ports.RouteReportSession{}, cpipc.ErrDenied
	}
	err := s.Store.InGatewaySession(ctx, p.node, func(tx *postgres.GatewaySessionTx) error {
		if !p.valid(p.node, tx.State, ref.SessionID) {
			return errcode.AGENT003
		}
		return nil
	})
	if err != nil {
		return ports.RouteReportSession{}, gatewaySignerError(err)
	}
	return ports.RouteReportSession{Ref: ref, Target: p.node.Peer.TargetID, KeyID: p.keyID,
		Challenge: work.Digest(p.offer.SessionChallenge), PublicKey: slices.Clone(p.public)}, nil
}

func gatewayWatermarks(ctx context.Context, tx *postgres.GatewaySessionTx) ([]*agentwire.Watermark, error) {
	rows, err := tx.ReadWatermarks(ctx)
	marks := make([]*agentwire.Watermark, 0, len(rows))
	for _, row := range rows {
		marks = append(marks, &agentwire.Watermark{ResourceId: row.Resource.String(), MaxGeneration: uint64(row.Generation)})
	}
	return marks, err
}

func (s *GatewaySessionSigner) sign(frame agentwire.Message) ([]byte, error) {
	body, err := agentwire.SigningInput(frame)
	if err != nil {
		return nil, err
	}
	return s.Key.Sign(body)
}

func (s *GatewaySessionSigner) workKey(ctx context.Context, tx *postgres.GatewaySessionTx, now, until time.Time) (string, error) {
	if until.Before(now) {
		return "", errcode.AGENT003
	}
	public := s.Key.PublicKey()
	return tx.WorkKey(ctx, public[:], now, until)
}

// gatewaySignerError sends a refusal the signer decided (a revoked or unknown
// node, a scope or state the identity refuses) as cpipc.ErrDenied; any other
// failure crosses as one without a decision.
func gatewaySignerError(err error) error {
	if errcode.Of(err) == errcode.AGENT003 || signerRefusal(err) || errors.Is(err, postgres.ErrNotFound) {
		return cpipc.ErrDenied
	}
	return err
}
