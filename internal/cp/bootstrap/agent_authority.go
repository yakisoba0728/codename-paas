package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type agentAuthority struct {
	store         *postgres.Store
	installation  work.ID
	key           signer.SigningKey
	keyID         string
	nodeCA        []byte
	issuer        signer.Authority
	replacement   *signer.ReplacementAuthority
	registry      *signer.Registry
	registration  *agentRegistryStore
	retryVersions *heldRetryHellos
}

type agentAuthorityTx struct {
	authority agentAuthority
	scope     postgres.AgentScope
	row       postgres.AgentIdentityRow
	key       postgres.WorkSigningKeyRow
	tx        *postgres.AgentTx
	now       time.Time
	cert      sessionCertificate
}

func (a agentAuthority) handle(ctx context.Context, verb cpipc.SessionVerb, req cpipc.AgentRequest) ([]byte, error) {
	scope := postgres.AgentScope{Installation: a.installation, Org: req.Org, Agent: req.Agent}
	if verb == cpipc.AgentClearRenewalReplay {
		return nil, a.store.ClearRenewalReplay(ctx, scope, req.Session)
	}
	if verb == cpipc.AgentCloseSession {
		return nil, a.store.InAgentTx(ctx, scope, false, func(tx *postgres.AgentTx) error {
			return tx.CloseSession(ctx, req.Session)
		})
	}
	var outgoing []byte
	inTx := func(run func(*postgres.AgentTx) error) error {
		if verb == cpipc.AgentConfirm && req.RenewalReplay {
			return a.store.InRenewalReplayTx(ctx, scope, run)
		}
		return a.store.InAgentTx(ctx, scope, verb == cpipc.AgentConfirm || renewalLease(verb, req), run)
	}
	err := inTx(func(tx *postgres.AgentTx) error {
		loadIdentity := tx.Identity
		switch verb {
		case cpipc.AgentAuthenticate, cpipc.AgentCheckpoint, cpipc.AgentConfirm, cpipc.AgentCheck, cpipc.AgentCheckActive, cpipc.AgentAck:
			loadIdentity = tx.ReportingIdentity
		case cpipc.AgentLease, cpipc.AgentWork, cpipc.AgentCheckWork, cpipc.AgentRenew, cpipc.AgentRotationBegin, cpipc.AgentRotationFinish,
			cpipc.AgentClusterVerification, cpipc.AgentClearRenewalReplay, cpipc.AgentCloseSession:
		}
		identity, err := loadIdentity(ctx)
		if err != nil {
			return err
		}
		if _, _, ok := sessionRole(identity.RoleNames); !ok {
			return cpipc.ErrDenied
		}
		key, err := tx.SigningKey(ctx, a.keyID, identity.Trust)
		if err != nil {
			return err
		}
		if key.Public != a.key.PublicKey() {
			return cpipc.ErrDenied
		}
		active := agentAuthorityTx{authority: a, scope: scope, row: identity, key: key, tx: tx, now: time.Now().UTC()}
		outgoing, err = active.handle(ctx, verb, req)
		return err
	})
	switch {
	case errors.Is(err, postgres.ErrNotFound):
		if verb == cpipc.AgentAck || verb == cpipc.AgentWork || verb == cpipc.AgentLease || verb == cpipc.AgentCheckWork {
			return nil, nil
		}
		return nil, cpipc.ErrDenied
	case signerRefusal(err):
		return nil, cpipc.ErrDenied
	case err != nil:
		// The gateway reads only ErrUnavailable as a check that reached no
		// decision (the IPC server answers it as unavailable) and any other
		// failure as a refusal; the label names the failure without the raw
		// error.
		slog.WarnContext(ctx, "agent authority call failed without a decision",
			"verb", string(verb), "reason", authorityFailureReason(err))
		return nil, fmt.Errorf("%w: %w", cpipc.ErrUnavailable, err)
	default:
		a.confirmRetryHello(verb, req, outgoing)
		return outgoing, nil
	}
}

// signerRefusal reports a refusal the signer decided: the identity's scope
// or state refuses the call, or a check refused it directly with
// cpipc.ErrDenied (an expired certificate, a mismatched binding). Neither is
// logged as a failure without a decision.
func signerRefusal(err error) bool {
	return errors.Is(err, errcode.AGENT003) || errors.Is(err, postgres.ErrTenantScope) ||
		errors.Is(err, trust.ErrDenied) || errors.Is(err, cpipc.ErrDenied)
}

// authorityFailureReason labels a signer failure that is not a refusal with
// a fixed string: the caller's cancellation or deadline, or the store.
func authorityFailureReason(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, cpipc.ErrUnavailable):
		return "unavailable"
	default:
		return "store"
	}
}

func (a agentAuthority) confirmRetryHello(verb cpipc.SessionVerb, req cpipc.AgentRequest, response []byte) {
	if verb == cpipc.AgentConfirm && len(response) == 1 && agentwire.ObservationMode(response[0]) == agentwire.Normal ||
		verb == cpipc.AgentLease && len(response) != 0 {
		a.retryVersions.confirm(req.Org, req.Agent, req.Session)
	}
}

func (a agentAuthorityTx) handle(ctx context.Context, verb cpipc.SessionVerb, req cpipc.AgentRequest) ([]byte, error) {
	if renewalLease(verb, req) {
		return a.handleRenewalLease(ctx, req)
	}
	if verb == cpipc.AgentConfirm && req.RenewalReplay {
		return a.confirmRenewalReplay(ctx, req)
	}
	cert, err := a.sessionCertificate(ctx, verb, req.Fingerprint)
	if err != nil {
		return nil, err
	}
	a.cert = cert
	switch verb {
	case cpipc.AgentAuthenticate:
		if sha256.Sum256(req.Frame) != req.Fingerprint || pki.VerifyPeer(a.authority.nodeCA, req.Frame, ports.PeerIdentity{
			InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, AgentID: a.scope.Agent,
			TargetID: a.row.Target, CertificateDigest: req.Fingerprint,
		}, work.Generation(a.row.Enrollment), work.Generation(a.row.Trust), a.now) != nil {
			return nil, cpipc.ErrDenied
		}
		data, err := agentwire.Encode(a.identity())
		if err != nil {
			return nil, err
		}
		var overlap int64
		if !a.cert.overlapUntil.IsZero() {
			overlap = a.cert.overlapUntil.UnixNano()
		}
		replaces := a.cert.replaces
		header, err := binary.Append(replaces[:], binary.BigEndian, overlap)
		return append(header, data...), err
	case cpipc.AgentCheck:
		return nil, nil
	case cpipc.AgentCheckActive:
		return nil, a.tx.CheckActiveSession(ctx, req.Session)
	case cpipc.AgentCheckWork:
		return []byte{1}, nil
	case cpipc.AgentCheckpoint:
		return a.checkpoint(ctx, req)
	case cpipc.AgentConfirm:
		return a.confirm(ctx, req, false)
	case cpipc.AgentClearRenewalReplay, cpipc.AgentCloseSession:
		return nil, cpipc.ErrDenied
	case cpipc.AgentLease:
		return a.lease(ctx, req, false)
	case cpipc.AgentClusterVerification:
		return nil, a.verifyCluster(ctx, req)
	case cpipc.AgentRenew:
		return a.renew(ctx, req)
	case cpipc.AgentRotationBegin, cpipc.AgentRotationFinish:
		return a.rotation(ctx, verb, req)
	case cpipc.AgentAck:
		return a.ack(ctx, req)
	case cpipc.AgentWork:
		return a.work(ctx, req.Session)
	default:
		return nil, cpipc.ErrDenied
	}
}

func renewalLease(verb cpipc.SessionVerb, req cpipc.AgentRequest) bool {
	return verb == cpipc.AgentLease && len(req.JournalProof) != 0
}

// sessionRole reports the target kind and role of an identity that holds exactly one of the
// agent roles. Each of them opens sessions, renews its certificate and, once the certificate
// expired, returns with an operator's approval (D-028 5항).
func sessionRole(names []string) (trust.TargetKind, work.AgentRole, bool) {
	if len(names) != 1 {
		return 0, 0, false
	}
	switch names[0] {
	case "workload":
		return trust.Server, work.RoleWorkload, true
	case "edge":
		return trust.Server, work.RoleEdge, true
	case "builder":
		return trust.Server, work.RoleBuilder, true
	case connectorRole:
		return trust.Cluster, work.RoleClusterConnector, true
	default:
		return 0, 0, false
	}
}

func (a agentAuthorityTx) isEdge() bool { return slices.Equal(a.row.RoleNames, []string{"edge"}) }

func (a agentAuthorityTx) isConnector() bool {
	return slices.Equal(a.row.RoleNames, []string{connectorRole})
}

func (a agentAuthorityTx) identity() *agentwire.Hello {
	role, kind := agentwire.WorkloadRole, agentwire.ServerTarget
	switch {
	case a.isEdge():
		role = agentwire.EdgeRole
	case a.isConnector():
		role, kind = agentwire.ClusterConnector, agentwire.ClusterTarget
	case slices.Equal(a.row.RoleNames, []string{"builder"}):
		role = agentwire.BuilderRole
	}
	return &agentwire.Hello{
		InstallationId: a.scope.Installation.String(), OrgId: a.scope.Org.String(), AgentId: a.scope.Agent.String(),
		TargetId: a.row.Target.String(), TargetKind: kind, Roles: []agentwire.AgentRole{role},
		TrustGeneration: a.row.Trust, EnrollmentGeneration: a.row.Enrollment,
	}
}

func (a agentAuthorityTx) checkpoint(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	h := new(agentwire.Hello)
	if agentwire.Decode(req.Frame, h) != nil || h.AgentId != a.scope.Agent.String() ||
		h.OrgId != a.scope.Org.String() || h.InstallationId != a.scope.Installation.String() ||
		h.TargetId != a.row.Target.String() || h.TrustGeneration != a.row.Trust ||
		h.EnrollmentGeneration != a.row.Enrollment || len(h.ClientNonce) != 32 {
		return nil, cpipc.ErrDenied
	}
	compatibility := agentwire.DockerCompatibility()
	switch {
	case a.isEdge():
		compatibility.Version = agentwire.HeldRetryEdgeVersion
		compatibility.Capabilities = edgeCapabilities(nil)
	case a.isConnector():
		compatibility = agentwire.KubernetesCompatibility(compatibility)
	}
	version, capabilities, compatible := compatibility.Negotiate(h)
	if version != req.Protocol || !slices.Equal(capabilities, req.Capabilities) {
		return nil, cpipc.ErrDenied
	}
	if a.isConnector() && compatible {
		binding, err := approvedConnectorBinding(ctx, a.tx, a.scope.Org, a.row.Target, h.Capabilities)
		if err != nil {
			return nil, err
		}
		compatible = binding != ""
		if compatible {
			capabilities = append(capabilities, binding)
		}
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	marks, err := a.watermarks(ctx)
	if err != nil {
		return nil, err
	}
	serverTime := agentwire.Timestamp(a.now)
	sessionID, err := a.checkpointSessionID(state, h.ClientNonce, serverTime.AsTime())
	if err != nil {
		return nil, err
	}
	challenge := work.SessionChallenge(sessionID)
	mode := agentwire.Normal
	if !compatible {
		mode = agentwire.ObserveOnly
	}
	response := &agentwire.HelloResult{
		ProtocolVersion: version, Capabilities: capabilities, SessionId: sessionID.String(), AgentId: a.scope.Agent.String(),
		TrustGeneration: a.row.Trust, EnrollmentGeneration: a.row.Enrollment, PolicyGeneration: a.row.Policy,
		ServerTime: serverTime, HeartbeatIntervalSeconds: 15, ObservationMode: mode,
		ExpectedJournalCounter: state.Counter, ExpectedJournalDigest: state.Digest[:], SessionChallenge: challenge[:],
		LastReceiptSequence: state.Counter, ResourceWatermarks: marks,
		CheckpointProof: &agentwire.CheckpointProof{
			ClientNonce: h.ClientNonce, KeyId: a.key.ID, ExpiresAt: agentwire.Timestamp(a.expiry(25 * time.Second)),
		},
	}
	encoded, err := a.sign(response, &response.CheckpointProof.Signature)
	if err == nil && mode == agentwire.Normal {
		a.authority.retryVersions.offer(a.scope.Org, a.scope.Agent, sessionID, h.AgentVersion, capabilities)
	}
	return encoded, err
}

func (a agentAuthorityTx) confirm(ctx context.Context, req cpipc.AgentRequest, renewing bool) ([]byte, error) {
	cp, proof := new(agentwire.HelloResult), new(agentwire.JournalProof)
	if agentwire.Decode(req.Checkpoint, cp) != nil || agentwire.Decode(req.Frame, proof) != nil ||
		!a.validCheckpoint(cp, req.Session) || !a.verifyReport(proof, proof.ReportProof, req.Session) ||
		!bytes.Equal(proof.SessionChallenge, cp.SessionChallenge) ||
		proof.ReportProof.ReportSequence != 0 || len(proof.JournalDigest) != 32 {
		return nil, cpipc.ErrDenied
	}
	if proof.HistoryRegression != nil {
		if req.RenewalReplay || renewing {
			return nil, cpipc.ErrDenied
		}
		return a.regression(ctx, req)
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if !a.matchesConfirmation(req, state, cp, proof, renewing) {
		return nil, cpipc.ErrDenied
	}
	instance, err := work.ParseID(proof.JournalInstance)
	if err != nil || instance == (work.ID{}) {
		return nil, cpipc.ErrDenied
	}
	counter := proof.ReportProof.JournalCounter
	if counter < state.Counter || (counter == state.Counter && !bytes.Equal(proof.JournalDigest, state.Digest[:])) ||
		(state.Instance != (work.ID{}) && state.Instance != instance) {
		return []byte{byte(agentwire.Diverged)}, nil
	}
	if req.RenewalReplay {
		return a.admitRenewalReplay(ctx, req.Session, state, cp, counter)
	}
	switch cp.ObservationMode {
	case agentwire.Normal:
		return a.confirmSession(ctx, req, state, instance, cp.Capabilities, renewing)
	case agentwire.ObserveOnly:
		return []byte{byte(agentwire.ObserveOnly)}, nil
	case agentwire.UnspecifiedMode, agentwire.Diverged:
		return nil, cpipc.ErrDenied
	default:
		return nil, cpipc.ErrDenied
	}
}

func (a agentAuthorityTx) confirmSession(ctx context.Context, req cpipc.AgentRequest, state postgres.AgentCheckpointRow,
	instance work.ID, capabilities []string, renewing bool,
) ([]byte, error) {
	if !renewing {
		if !allowsOrdinaryConfirmation(len(a.cert.pending.Serial) == 0, req.Session) {
			return nil, cpipc.ErrDenied
		}
		overlap, err := a.tx.OverlappingCertificate(ctx, a.row)
		if err != nil {
			return nil, err
		}
		ref := ports.IdentityQuarantineRef{InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, AgentID: a.scope.Agent,
			EnrollmentGeneration: work.Generation(a.row.Enrollment), TrustGeneration: work.Generation(a.row.Trust)}
		admitted, err := a.tx.AdmitSession(ctx, ref, req.Session,
			ports.IdentityConnection{CertificateFingerprint: req.Fingerprint, Address: req.RemoteAddress}, overlap.ExpiresAt)
		if err != nil || !admitted {
			return []byte{byte(agentwire.UnspecifiedMode)}, err
		}
	}
	state.Instance, state.Session = instance, req.Session
	if err := a.confirmWritable(ctx, state, capabilities, renewing); err != nil {
		return nil, err
	}
	return []byte{byte(agentwire.Normal)}, a.tx.OpenSession(ctx, req.Session, req.RemoteAddress)
}

func (a agentAuthorityTx) confirmWritable(ctx context.Context, state postgres.AgentCheckpointRow, capabilities []string, renewing bool) error {
	if !renewing && !allowsOrdinaryConfirmation(len(a.cert.pending.Serial) == 0, state.Session) {
		return cpipc.ErrDenied
	}
	if err := a.tx.SaveCheckpoint(ctx, a.row, state); err != nil {
		return err
	}
	if a.isConnector() {
		if err := a.confirmConnector(ctx, state.Session, capabilities); err != nil {
			return err
		}
	}
	if a.isEdge() {
		if err := a.tx.ConfirmEdgeRouteBinding(ctx, state.Session, slices.Contains(capabilities, agentwire.EdgeRouteBindingCapability)); err != nil {
			return err
		}
	}
	docker := slices.Equal(a.row.RoleNames, []string{"workload"}) && slices.Contains(capabilities, work.DockerRevisionCapability)
	restart := (docker || a.isConnector()) && slices.Contains(capabilities, work.CapabilityRestart)
	if docker || restart {
		return a.tx.ConfirmWorkloadCapabilities(ctx, state.Session, docker, restart,
			docker && slices.Contains(capabilities, agentwire.DockerServingCapability))
	}
	return nil
}

// confirmConnector records the Gateway binding the connector session tested
// and its kubernetes-gateway-route agreement, in the per-session route
// capability flag that edge sessions also use.
func (a agentAuthorityTx) confirmConnector(ctx context.Context, session work.ID, capabilities []string) error {
	binding, err := approvedConnectorBinding(ctx, a.tx, a.scope.Org, a.row.Target, capabilities)
	if err != nil {
		return err
	}
	if binding == "" {
		return cpipc.ErrDenied
	}
	if err := a.tx.ConfirmClusterBinding(ctx, session, binding); err != nil {
		return err
	}
	return a.tx.ConfirmEdgeRouteBinding(ctx, session, slices.Contains(capabilities, agentwire.KubernetesGatewayRouteCapability))
}

func (a agentAuthorityTx) validCheckpoint(cp *agentwire.HelloResult, session work.ID) bool {
	p := cp.CheckpointProof
	if p == nil || p.KeyId != a.key.ID || p.ExpiresAt.CheckValid() != nil || !a.now.Before(p.ExpiresAt.AsTime()) ||
		!a.sameBinding(cp.AgentId, cp.SessionId, cp.TrustGeneration, cp.EnrollmentGeneration, session) || cp.PolicyGeneration != a.row.Policy {
		return false
	}
	challenge := work.SessionChallenge(session)
	body, err := agentwire.SigningInput(cp)
	return err == nil && bytes.Equal(challenge[:], cp.SessionChallenge) && ed25519.Verify(a.key.Public[:], body, p.Signature)
}

func (a agentAuthorityTx) verifyReport(message agentwire.Message, proof *agentwire.ReportProof, session work.ID) bool {
	challenge := work.SessionChallenge(session)
	if proof == nil || session == (work.ID{}) || proof.AgentId != a.scope.Agent.String() || proof.SessionId != session.String() ||
		proof.KeyId != hex.EncodeToString(a.row.KeyFingerprint[:]) || !bytes.Equal(proof.SessionChallenge, challenge[:]) {
		return false
	}
	body, err := agentwire.SigningInput(message)
	return err == nil && ed25519.Verify(a.row.PublicKey[:], body, proof.Signature)
}

func (a agentAuthorityTx) sameBinding(agent, sessionID string, trust, enrollment uint64, session work.ID) bool {
	return session != (work.ID{}) && agent == a.scope.Agent.String() && sessionID == session.String() &&
		trust == a.row.Trust && enrollment == a.row.Enrollment
}

func (a agentAuthorityTx) expiry(ttl time.Duration) time.Time {
	return minTime(a.now.Add(ttl), a.key.Expires, a.cert.expires)
}

func minTime(first time.Time, others ...time.Time) time.Time {
	for _, other := range others {
		if other.Before(first) {
			first = other
		}
	}
	return first
}

func (a agentAuthorityTx) sign(message agentwire.Message, signature *[]byte) ([]byte, error) {
	body, err := agentwire.SigningInput(message)
	if err != nil {
		return nil, err
	}
	*signature, err = a.authority.key.Sign(body)
	if err != nil {
		return nil, err
	}
	return agentwire.Encode(message)
}

func (a agentAuthorityTx) lease(ctx context.Context, req cpipc.AgentRequest, prepare bool) ([]byte, error) {
	h := new(agentwire.Heartbeat)
	confirming := len(req.JournalProof) != 0 && len(req.PreparedLease) != 0
	if agentwire.Decode(req.Frame, h) != nil || !h.Writable || h.Sequence == 0 || h.Sequence > math.MaxInt64 ||
		!a.sameBinding(a.scope.Agent.String(), h.SessionId, h.TrustGeneration, h.EnrollmentGeneration, req.Session) ||
		!a.verifyReport(h, h.ReportProof, req.Session) || h.ReportProof.ReportSequence != h.Sequence ||
		(len(h.RenewalLeaseSignature) != 0) != confirming ||
		h.SentAt.CheckValid() != nil || a.now.Sub(h.SentAt.AsTime()).Abs() > time.Minute {
		return nil, cpipc.ErrDenied
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if state.Session != req.Session || state.Counter != h.ReportProof.JournalCounter {
		return nil, cpipc.ErrDenied
	}
	if err := a.tx.CheckActiveSession(ctx, req.Session); err != nil {
		return nil, err
	}
	marks, err := heartbeatObservationWatermarks(h)
	if err != nil {
		return nil, err
	}
	if a.isConnector() {
		if err := a.checkClusterBinding(ctx, req.Session); err != nil {
			return nil, err
		}
	}
	expiry, err := a.leaseExpiry(ctx, state.Counter)
	if err != nil {
		return nil, err
	}
	if !time.Now().Before(expiry) {
		return nil, cpipc.ErrDenied
	}
	lease := &agentwire.SessionLease{
		AgentId: a.scope.Agent.String(), SessionId: req.Session.String(), Sequence: h.Sequence, PolicyGeneration: a.row.Policy,
		TrustGeneration: a.row.Trust, EnrollmentGeneration: a.row.Enrollment, IssuedAt: agentwire.Timestamp(a.now),
		ExpiresAt: agentwire.Timestamp(expiry), KeyId: a.key.ID,
	}
	if !a.isEdge() {
		if err := a.tx.RecordWorkloadLease(ctx, req.Session, lease.ExpiresAt.AsTime()); err != nil {
			return nil, err
		}
	}
	if err := a.tx.RecordObservationWatermarks(ctx, req.Session, h.Sequence, marks, expiry); err != nil {
		return nil, err
	}
	if !prepare {
		if err := a.tx.RecordJournalProof(ctx, req.Session, h.TrustGeneration, h.EnrollmentGeneration, h.ReportProof.JournalCounter); err != nil {
			return nil, err
		}
	}
	return a.signSessionLease(lease, prepare)
}

func (a agentAuthorityTx) signSessionLease(lease *agentwire.SessionLease, prepare bool) ([]byte, error) {
	if !prepare {
		return a.sign(lease, &lease.Signature)
	}
	body, err := agentwire.RenewalLeasePrepareInput(lease)
	if err != nil {
		return nil, err
	}
	lease.Signature, err = a.authority.key.Sign(body)
	if err != nil {
		return nil, err
	}
	return agentwire.Encode(lease)
}

func heartbeatObservationWatermarks(h *agentwire.Heartbeat) ([]postgres.ObservationWatermark, error) {
	if len(h.ObservationWatermarks) > agentwire.ObservationWatermarkLimit {
		return nil, cpipc.ErrDenied
	}
	marks := make([]postgres.ObservationWatermark, 0, len(h.ObservationWatermarks))
	var previous string
	for _, mark := range h.ObservationWatermarks {
		resource, sequence := mark.GetResourceId(), mark.GetSequence()
		id, err := work.ParseID(resource)
		if err != nil || id == (work.ID{}) || resource != id.String() || resource <= previous || sequence == 0 || sequence >= h.Sequence {
			return nil, cpipc.ErrDenied
		}
		marks = append(marks, postgres.ObservationWatermark{Resource: id, Sequence: sequence})
		previous = resource
	}
	return marks, nil
}

func (a agentAuthorityTx) watermarks(ctx context.Context) ([]*agentwire.Watermark, error) {
	rows, err := a.tx.Watermarks(ctx)
	if err != nil {
		return nil, err
	}
	marks := make([]*agentwire.Watermark, len(rows))
	for i, row := range rows {
		marks[i] = &agentwire.Watermark{ResourceId: row.Resource.String(), MaxGeneration: row.Generation}
	}
	return marks, nil
}

func (a agentAuthorityTx) ackCheckpoint(ctx context.Context, req cpipc.AgentRequest) (postgres.AgentCheckpointRow, error) {
	if req.Session == (work.ID{}) || req.Sequence == 0 || req.Sequence > math.MaxInt64 {
		return postgres.AgentCheckpointRow{}, cpipc.ErrDenied
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return postgres.AgentCheckpointRow{}, err
	}
	replaying := a.replaysRenewal(state, req.Session) && req.Sequence > state.ReplayAfter && req.Sequence <= state.ReplayThrough
	if (state.Session != req.Session && !replaying) || req.Sequence > state.Counter+1 {
		return postgres.AgentCheckpointRow{}, cpipc.ErrDenied
	}
	return state, nil
}

func (a agentAuthorityTx) ack(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	state, err := a.ackCheckpoint(ctx, req)
	if err != nil {
		return nil, err
	}
	row, err := a.tx.CommittedReceipt(ctx, a.row, req.Sequence)
	if err != nil {
		return nil, err
	}
	receipt, err := a.verifyCommittedReceipt(row, req.Sequence)
	if err != nil {
		return nil, err
	}
	if req.Sequence == state.Counter+1 {
		if slices.Equal(a.row.RoleNames, []string{"builder"}) && (receipt.ReceiptPhase == agentwire.Completed || receipt.ReceiptPhase == agentwire.Rejected) {
			if err := a.recordBuilderTerminal(ctx, row, receipt); err != nil {
				return nil, err
			}
		}
		state.Counter = req.Sequence
		state.Digest = sha256.Sum256(append(state.Digest[:], row.ContentDigest[:]...))
		if err := a.tx.SaveCheckpoint(ctx, a.row, state); err != nil {
			return nil, err
		}
		if err := a.tx.SaveWatermark(ctx, row.Resource, row.Generation, req.Sequence); err != nil {
			return nil, err
		}
	}
	marks, err := a.watermarks(ctx)
	if err != nil {
		return nil, err
	}
	challenge := work.SessionChallenge(req.Session)
	ack := &agentwire.ReceiptAck{
		OperationId: receipt.OperationId, Step: receipt.Step, Sequence: receipt.Sequence, ReceiptPhase: receipt.ReceiptPhase,
		WorkDigest: receipt.WorkDigest, CommittedReportSequence: req.Sequence, ResourceWatermarks: marks,
		AgentId: a.scope.Agent.String(), SessionId: req.Session.String(), SessionChallenge: challenge[:],
		TrustGeneration: a.row.Trust, EnrollmentGeneration: a.row.Enrollment, KeyId: a.key.ID,
	}
	return a.sign(ack, &ack.Signature)
}

func (a agentAuthorityTx) verifyCommittedReceipt(row postgres.CommittedNodeReceipt, sequence uint64) (*agentwire.Receipt, error) {
	receipt, err := agentwire.DecodeCommittedReceipt(row.SigningBytes, row.Signature)
	if err != nil {
		return nil, cpipc.ErrDenied
	}
	proof := receipt.ReportProof
	sessionID, err := work.ParseID(proof.SessionId)
	if err != nil || !a.verifyReport(receipt, proof, sessionID) ||
		!a.sameBinding(receipt.AgentId, proof.SessionId, receipt.TrustGeneration, receipt.EnrollmentGeneration, sessionID) ||
		receipt.TargetId != a.row.Target.String() || proof.ReportSequence != sequence || proof.JournalCounter != sequence ||
		!matchesCommittedReceipt(receipt, row) {
		return nil, cpipc.ErrDenied
	}
	digest, err := agentwire.ReceiptDigest(receipt)
	if err != nil || digest != row.ContentDigest {
		return nil, cpipc.ErrDenied
	}
	return receipt, nil
}

func matchesCommittedReceipt(receipt *agentwire.Receipt, row postgres.CommittedNodeReceipt) bool {
	if receipt.OperationId != row.Operation.String() || receipt.Step != row.Step || receipt.Sequence != row.Sequence ||
		receipt.Attempt != row.Attempt || receipt.ResourceGeneration != row.Generation ||
		receipt.ResourceFence != row.ResourceFence || receipt.LeaseFence != row.LeaseFence || !bytes.Equal(receipt.WorkDigest, row.WorkDigest[:]) {
		return false
	}
	switch receipt.ReceiptPhase {
	case agentwire.Accepted:
		return row.Phase == "Accepted"
	case agentwire.Completed:
		return row.Phase == "Completed" && receipt.ObservedGeneration == row.Generation &&
			len(receipt.ResourceIds) == 1 && receipt.ResourceIds[0] == row.Resource.String()
	case agentwire.Rejected:
		return row.Phase == "Rejected"
	case agentwire.ResultUnknown:
		return row.Phase == "ResultUnknown"
	case agentwire.UnspecifiedReceipt:
		return false
	default:
		return false
	}
}

func (a agentAuthorityTx) regression(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	proof, err := agentwire.DecodeJournalReport(req.Frame)
	if err != nil || proof.Regression == nil {
		return nil, cpipc.ErrDenied
	}
	node, err := a.trustIdentity()
	if err != nil {
		return nil, err
	}
	journal := signer.JournalAuthority{
		Identity:     node,
		Installation: trust.InstallState{Writer: trust.Signer, Generation: node.TrustGeneration},
		Session: signer.ReportSession{
			Ref:       ports.AgentSessionRef{SessionID: req.Session},
			Challenge: ports.SessionChallenge(work.SessionChallenge(req.Session)),
		},
		Hello: ports.SignedCheckpoint(ports.NewWirePayload(req.Checkpoint)),
		Key: signer.KeyRecord{
			Writer: trust.Signer, ID: a.key.ID, InstallationID: a.scope.Installation,
			Generation: node.TrustGeneration, Public: a.key.Public, NotBefore: a.key.NotBefore, ExpiresAt: a.key.Expires,
		},
	}
	digest, err := journal.VerifyRegression(proof.Regression, a.now)
	if err != nil {
		return nil, err
	}
	if err := a.tx.HoldInstallation(ctx, digest); err != nil {
		return nil, err
	}
	return []byte{byte(agentwire.Diverged)}, nil
}

func (a agentAuthorityTx) work(ctx context.Context, session work.ID) ([]byte, error) {
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if session == (work.ID{}) || state.Session != session {
		return nil, cpipc.ErrDenied
	}
	step, err := a.tx.PendingWork(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if evidence := step.PendingBuildEvidence(); evidence != nil {
		return a.pendingBuilderWork(*evidence)
	}
	if a.isConnector() {
		return a.connectorWork(ctx, step)
	}
	evidence, err := step.Evidence(ctx)
	if err != nil {
		return nil, err
	}
	if evidence.Agent != a.scope.Agent {
		return nil, cpipc.ErrDenied
	}
	secrets := workEvidenceStore{installation: a.scope.Installation}
	if err := secrets.approveDockerSecrets(ctx, step, &evidence, a.row); err != nil {
		return nil, err
	}
	var retired retiredInstance
	if evidence.Stage == postgres.StageDrain {
		if retired, err = proposedRetirement(evidence.Input); err != nil {
			return nil, cpipc.ErrDenied
		}
	}
	var route []byte
	if evidence.Stage == postgres.StageShift {
		route = evidence.Input
	}
	view, err := newWorkEvidence(step, evidence, a.row, a.key, a.scope.Installation, retired, route)
	if err != nil {
		return nil, err
	}
	return view.restore(a.now)
}

// connectorWork restores the envelope this signer already signed for the
// connector. The stored input is accepted only under that signature.
func (a agentAuthorityTx) connectorWork(ctx context.Context, step *postgres.SigningStepTx) ([]byte, error) {
	evidence, err := step.KubernetesEvidence(ctx)
	if err != nil {
		return nil, err
	}
	input, err := agentwire.DecodeSignerInput(evidence.Input)
	if err != nil || evidence.Agent != a.scope.Agent {
		return nil, cpipc.ErrDenied
	}
	view, err := newConnectorEvidence(step, evidence, a.row, a.key, a.scope.Installation, input, evidence.Input)
	if err != nil {
		return nil, err
	}
	return view.restore(a.now)
}
