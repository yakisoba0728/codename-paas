package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type sessionCertificate struct {
	pending          postgres.AgentCertificateRow
	replaces         work.Digest
	expires          time.Time
	renewalCommitted bool
}

func (a agentAuthorityTx) confirmRenewalReplay(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	cert, err := a.sessionCertificate(ctx, cpipc.AgentAuthenticate, req.Fingerprint)
	if err != nil {
		return nil, err
	}
	if cert.replaces == (work.Digest{}) {
		return nil, cpipc.ErrDenied
	}
	a.cert = cert
	return a.confirm(ctx, req)
}

// Admit only receipt sequences covered by the signed journal proof, leaving the
// previous session and its work lease in place.
func (a agentAuthorityTx) admitRenewalReplay(ctx context.Context, session work.ID, state postgres.AgentCheckpointRow,
	cp *agentwire.HelloResult, counter uint64) ([]byte, error) {
	if cp.ObservationMode != agentwire.Normal || counter <= state.Counter || counter > math.MaxInt64 {
		return nil, cpipc.ErrDenied
	}
	return []byte{byte(agentwire.Normal)}, a.tx.AdmitRenewalReplay(ctx, session, cp.CheckpointProof.ExpiresAt.AsTime(), cp.ExpectedJournalCounter, counter)
}

func (a agentAuthorityTx) replaysRenewal(state postgres.AgentCheckpointRow, session work.ID) bool {
	return state.ReplaySession == session && a.now.Before(state.ReplayUntil)
}

func (a agentAuthorityTx) matchesConfirmation(req cpipc.AgentRequest, state postgres.AgentCheckpointRow,
	cp *agentwire.HelloResult, proof *agentwire.JournalProof) bool {
	if len(req.JournalProof) != 0 && a.replaysRenewal(state, req.Session) {
		return state.Counter == state.ReplayThrough && state.Counter == proof.ReportProof.JournalCounter &&
			bytes.Equal(state.Digest[:], proof.JournalDigest)
	}
	return state.Counter == cp.ExpectedJournalCounter && bytes.Equal(state.Digest[:], cp.ExpectedJournalDigest)
}

func (a agentAuthorityTx) handleRenewalLease(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	if len(req.PreparedLease) != 0 {
		return a.leaseRenewal(ctx, req)
	}
	var lease []byte
	err := a.tx.PreviewRenewal(ctx, func(preview *postgres.AgentTx) error {
		a.tx = preview
		var err error
		lease, err = a.leaseRenewal(ctx, req)
		return err
	})
	return lease, err
}

// The first lease is signed in a transaction that the caller rolls back.
// Only a heartbeat echoing that signed lease may commit the takeover.
func (a agentAuthorityTx) leaseRenewal(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	cert, err := a.sessionCertificate(ctx, cpipc.AgentAuthenticate, req.Fingerprint)
	if err != nil {
		return nil, err
	}
	if cert.replaces == (work.Digest{}) {
		return nil, cpipc.ErrDenied
	}
	a.cert = cert
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if req.PreviousSession == (work.ID{}) || state.Session != req.PreviousSession || !a.validRenewalHeartbeat(req) {
		return nil, cpipc.ErrDenied
	}
	confirm := req
	confirm.Frame = req.JournalProof
	mode, err := a.confirm(ctx, confirm)
	if err != nil {
		return nil, err
	}
	if len(mode) != 1 || mode[0] != byte(agentwire.Normal) {
		return nil, cpipc.ErrDenied
	}
	return a.lease(ctx, req, len(req.PreparedLease) == 0)
}

func (a agentAuthorityTx) validRenewalHeartbeat(req cpipc.AgentRequest) bool {
	h := new(agentwire.Heartbeat)
	if agentwire.Decode(req.Frame, h) != nil {
		return false
	}
	if len(req.PreparedLease) == 0 {
		return len(h.RenewalLeaseSignature) == 0
	}
	lease := new(agentwire.SessionLease)
	if agentwire.Decode(req.PreparedLease, lease) != nil || lease.Sequence == 0 || lease.Sequence >= math.MaxInt64 ||
		h.Sequence != lease.Sequence+1 || len(h.RenewalLeaseSignature) != ed25519.SignatureSize ||
		!bytes.Equal(h.RenewalLeaseSignature, lease.Signature) ||
		lease.KeyId != a.key.ID || lease.PolicyGeneration != a.row.Policy ||
		!a.sameBinding(lease.AgentId, lease.SessionId, lease.TrustGeneration, lease.EnrollmentGeneration, req.Session) ||
		lease.ExpiresAt.CheckValid() != nil || !a.now.Before(lease.ExpiresAt.AsTime()) {
		return false
	}
	body, err := agentwire.RenewalLeasePrepareInput(lease)
	return err == nil && ed25519.Verify(a.key.Public[:], body, lease.Signature)
}

func (a agentAuthorityTx) sessionCertificate(ctx context.Context, verb cpipc.SessionVerb, fingerprint work.Digest) (sessionCertificate, error) {
	current, err := a.nodeCertificate(postgres.AgentCertificateRow{
		Chain: a.row.Certificate, IssuedAt: a.row.IssuedAt, ExpiresAt: a.row.ExpiresAt,
	})
	if err != nil {
		return sessionCertificate{}, err
	}
	if a.now.Before(current.ExpiresAt) &&
		(fingerprint == current.Fingerprint || verb == cpipc.AgentAck || verb == cpipc.AgentWork) {
		result := sessionCertificate{expires: current.ExpiresAt}
		if verb == cpipc.AgentAuthenticate {
			// A reconnect can finish a handoff whose first lease was not delivered.
			previous, err := a.overlappingCertificate(ctx)
			if err != nil {
				return sessionCertificate{}, err
			}
			result.replaces = previous.Fingerprint
			result.renewalCommitted = result.replaces != (work.Digest{})
		}
		return result, nil
	}
	switch verb {
	case cpipc.AgentAuthenticate, cpipc.AgentCheck, cpipc.AgentCheckWork, cpipc.AgentCheckpoint, cpipc.AgentConfirm:
		pending, err := a.pendingSessionCertificate(ctx, fingerprint, current.Fingerprint)
		if err != nil || !pending.expires.IsZero() {
			return pending, err
		}
	case cpipc.AgentLease, cpipc.AgentAck, cpipc.AgentRenew, cpipc.AgentWork, cpipc.AgentRotationBegin, cpipc.AgentRotationFinish, cpipc.AgentClusterVerification, cpipc.AgentClearRenewalReplay:
	}
	if verb == cpipc.AgentCheck || verb == cpipc.AgentLease {
		cert, err := a.overlappingCertificate(ctx)
		if err != nil {
			return sessionCertificate{}, err
		}
		if fingerprint != (work.Digest{}) && fingerprint == cert.Fingerprint && a.now.Before(cert.ExpiresAt) {
			return sessionCertificate{expires: cert.ExpiresAt}, nil
		}
	}
	return sessionCertificate{}, cpipc.ErrDenied
}

func (a agentAuthorityTx) pendingSessionCertificate(ctx context.Context, fingerprint, current work.Digest) (sessionCertificate, error) {
	row, err := a.tx.PendingCertificate(ctx, a.row)
	if err != nil {
		return sessionCertificate{}, err
	}
	pending, err := a.nodeCertificate(row)
	if err != nil {
		return sessionCertificate{}, err
	}
	if pending.Revoked || fingerprint == (work.Digest{}) || fingerprint != pending.Fingerprint ||
		a.now.Before(pending.IssuedAt) || !a.now.Before(pending.ExpiresAt) {
		return sessionCertificate{}, nil
	}
	return sessionCertificate{pending: row, replaces: current, expires: pending.ExpiresAt}, nil
}

func (a agentAuthorityTx) overlappingCertificate(ctx context.Context) (trust.Certificate, error) {
	row, err := a.tx.OverlappingCertificate(ctx, a.row)
	if err != nil {
		return trust.Certificate{}, err
	}
	return a.nodeCertificate(row)
}

func (a agentAuthorityTx) nodeCertificate(row postgres.AgentCertificateRow) (trust.Certificate, error) {
	if len(row.Chain) == 0 {
		return trust.Certificate{}, nil
	}
	certs, err := x509.ParseCertificates(row.Chain)
	if err != nil || len(certs) == 0 {
		return trust.Certificate{}, cpipc.ErrDenied
	}
	return trust.Certificate{
		Certificate: ports.Certificate{ChainDER: row.Chain, ExpiresAt: row.ExpiresAt},
		IssuedAt:    row.IssuedAt, Fingerprint: sha256.Sum256(certs[0].Raw), Revoked: row.Revoked,
		TrustGeneration: work.Generation(a.row.Trust), EnrollmentGeneration: work.Generation(a.row.Enrollment),
	}, nil
}

func (a agentAuthorityTx) trustIdentity() (trust.Identity, error) {
	current, err := a.nodeCertificate(postgres.AgentCertificateRow{
		Chain: a.row.Certificate, IssuedAt: a.row.IssuedAt, ExpiresAt: a.row.ExpiresAt,
	})
	if err != nil {
		return trust.Identity{}, err
	}
	kind, role, ok := sessionRole(a.row.RoleNames)
	if !ok {
		return trust.Identity{}, cpipc.ErrDenied
	}
	return trust.Identity{
		Target:  trust.Target{InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, TargetID: a.row.Target, Kind: kind},
		AgentID: a.scope.Agent, Roles: []work.AgentRole{role},
		EnrollmentGeneration: work.Generation(a.row.Enrollment), TrustGeneration: work.Generation(a.row.Trust),
		PublicKey: a.row.PublicKey, SealingKeyID: a.row.SealID, Current: current,
	}, nil
}

func (a agentAuthorityTx) authenticatedPeer(fingerprint work.Digest, node trust.Identity) ports.AuthenticatedAgent {
	return ports.AuthenticatedAgent{
		Peer: ports.PeerIdentity{
			InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, AgentID: a.scope.Agent,
			TargetID: a.row.Target, CertificateDigest: fingerprint,
		},
		EnrollmentGeneration: node.EnrollmentGeneration, Roles: node.Roles,
	}
}

func (a agentAuthorityTx) renewalIdentity(ctx context.Context, req cpipc.AgentRequest) (trust.Identity, error) {
	message := new(agentwire.CertificateRenewal)
	if agentwire.Decode(req.Frame, message) != nil || message.ReportProof == nil {
		return trust.Identity{}, cpipc.ErrDenied
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return trust.Identity{}, err
	}
	if state.Session != req.Session || state.Counter != message.ReportProof.JournalCounter {
		return trust.Identity{}, cpipc.ErrDenied
	}
	node, err := a.trustIdentity()
	if err != nil {
		return trust.Identity{}, err
	}
	candidate, err := a.tx.PendingCertificate(ctx, a.row)
	if err != nil {
		return trust.Identity{}, err
	}
	node.Pending, err = a.nodeCertificate(candidate)
	return node, err
}

func (a agentAuthorityTx) renew(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	node, err := a.renewalIdentity(ctx, req)
	if err != nil {
		return nil, err
	}
	binding := signer.ReportSession{
		Writer: trust.Signer, TargetID: a.row.Target, KeyID: hex.EncodeToString(a.row.KeyFingerprint[:]),
		Challenge: ports.SessionChallenge(work.SessionChallenge(req.Session)),
		Ref: ports.AgentSessionRef{AgentID: a.scope.Agent, SessionID: req.Session,
			TrustGeneration: node.TrustGeneration, EnrollmentGeneration: node.EnrollmentGeneration},
	}
	result, event, err := signer.RenewCertificate(a.authority.issuer, a.authenticatedPeer(req.Fingerprint, node),
		ports.SignedReport(ports.NewWirePayload(req.Frame)), node, binding, a.now)
	if err != nil {
		return nil, err
	}
	chain, err := x509.ParseCertificates(result.ChainDER)
	if err != nil || len(chain) == 0 {
		return nil, cpipc.ErrUnavailable
	}
	if err := a.savePendingRenewal(ctx, req.Session, result, event, chain[0].SerialNumber.Bytes()); err != nil {
		return nil, err
	}
	der := make([][]byte, len(chain))
	for i, cert := range chain {
		der[i] = cert.Raw
	}
	return agentwire.Encode(&agentwire.CertificateResult{
		CertificateChainDer: der, ExpiresAt: agentwire.Timestamp(result.ExpiresAt),
		EnrollmentGeneration: a.row.Enrollment, TrustGeneration: a.row.Trust,
	})
}

func (a agentAuthorityTx) activateRenewal(ctx context.Context, session work.ID) error {
	if len(a.cert.pending.Serial) == 0 {
		return nil
	}
	if err := a.tx.ActivateCertificate(ctx, a.row, a.cert.pending, a.now, a.now.Add(trust.RenewalOverlap)); err != nil {
		return err
	}
	return a.tx.AuditRenewal(ctx, session, "activated")
}

func (a agentAuthorityTx) savePendingRenewal(ctx context.Context, session work.ID, cert trust.Certificate, event signer.RenewalEvent, serial []byte) error {
	switch event {
	case signer.RenewalIssued:
		if err := a.tx.InsertPendingCertificate(ctx, a.row, cert.ChainDER, serial, cert.IssuedAt, cert.ExpiresAt); err != nil {
			return err
		}
		return a.tx.AuditRenewal(ctx, session, "issued")
	case signer.RenewalReclaimed:
		return a.tx.AuditRenewal(ctx, session, "reclaimed")
	case signer.RenewalActivated:
		return trust.ErrDenied
	default:
		return trust.ErrDenied
	}
}

func (a agentAuthorityTx) recordRenewal(ctx context.Context, node trust.Identity, event signer.RenewalEvent) error {
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return err
	}
	if state.Session == (work.ID{}) {
		return trust.ErrDenied
	}
	if event == signer.RenewalActivated {
		a.cert.pending, err = a.tx.PendingCertificate(ctx, a.row)
		if err != nil {
			return err
		}
		if len(a.cert.pending.Serial) == 0 {
			return trust.ErrDenied
		}
		return a.activateRenewal(ctx, state.Session)
	}
	cert := node.Pending
	chain, err := x509.ParseCertificates(cert.ChainDER)
	if err != nil || len(chain) == 0 {
		return trust.ErrDenied
	}
	return a.savePendingRenewal(ctx, state.Session, cert, event, chain[0].SerialNumber.Bytes())
}
