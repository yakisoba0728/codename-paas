package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type agentRegistryStore struct {
	authority agentAuthority
	tokens    *signer.EnrollmentTokens
	locate    func(context.Context, work.Digest) (ports.EnrollmentKey, error)
}

func (s agentRegistryStore) LocateEnrollment(ctx context.Context, token secretvalue.Value) (ports.EnrollmentKey, error) {
	if s.tokens == nil || s.locate == nil {
		return ports.EnrollmentKey{}, trust.ErrDenied
	}
	mac, err := s.tokens.LookupMAC(token)
	if err != nil {
		return ports.EnrollmentKey{}, err
	}
	ref, err := s.locate(ctx, mac)
	if errors.Is(err, cpipc.ErrDenied) {
		return ports.EnrollmentKey{}, trust.ErrDenied
	}
	return ref, err
}

func (s agentRegistryStore) InRegistration(ctx context.Context, lookup signer.RegistrationLookup, run func(context.Context, signer.RegistrationTx) error) error {
	if lookup.Agent.AgentID != (work.ID{}) {
		return registrationAccessError(s.inAgent(ctx, lookup.Agent, run))
	}
	key := ports.EnrollmentKey{OrganizationID: lookup.OrganizationID, EnrollmentID: lookup.EnrollmentID}
	if key.EnrollmentID == (work.ID{}) {
		key = ports.EnrollmentKey{OrganizationID: lookup.Approval.OrganizationID, EnrollmentID: work.ID(lookup.Approval.OperationID)}
	}
	err := s.authority.store.InEnrollment(ctx, s.authority.installation, key, func(tx *postgres.EnrollmentTx) error {
		row, err := tx.Read(ctx)
		if err != nil {
			return err
		}
		view := registryTx{authority: s.authority, enrollment: tx, row: row, now: time.Now().UTC()}
		return run(ctx, view)
	})
	return registrationAccessError(err)
}

func (s agentRegistryStore) inAgent(ctx context.Context, peer ports.PeerIdentity, run func(context.Context, signer.RegistrationTx) error) error {
	if peer.InstallationID != s.authority.installation {
		return trust.ErrDenied
	}
	scope := postgres.AgentScope{Installation: peer.InstallationID, Org: peer.OrganizationID, Agent: peer.AgentID}
	return s.authority.store.InAgentTx(ctx, scope, false, func(db *postgres.AgentTx) error {
		row, err := db.Identity(ctx)
		if err != nil {
			return err
		}
		if !slices.Equal(row.RoleNames, []string{"workload"}) {
			return trust.ErrDenied
		}
		now := time.Now().UTC()
		active := agentAuthorityTx{authority: s.authority, scope: scope, tx: db, row: row, now: now}
		node, err := active.trustIdentity()
		if err != nil {
			return err
		}
		agent := agentReplacementTx{active, node}
		return run(ctx, registryTx{authority: s.authority, agent: &agent, now: now})
	})
}

func registrationAccessError(err error) error {
	if errors.Is(err, postgres.ErrNotFound) || errors.Is(err, postgres.ErrTenantScope) {
		return trust.ErrDenied
	}
	return err
}

type registryTx struct {
	authority  agentAuthority
	enrollment *postgres.EnrollmentTx
	agent      *agentReplacementTx
	row        postgres.AgentEnrollmentRow
	now        time.Time
}

func (r registryTx) scope() trust.EnrollmentScope {
	kind, role := trust.Server, work.RoleWorkload
	if r.row.Runtime == "kubernetes" {
		kind, role = trust.Cluster, work.RoleClusterConnector
	}
	return trust.EnrollmentScope{
		Target: trust.Target{InstallationID: r.authority.installation, OrganizationID: r.row.Org, TargetID: r.row.Target, Kind: kind},
		Roles:  []work.AgentRole{role}, TrustGeneration: work.Generation(r.row.Trust),
	}
}

func (r registryTx) Installation(ctx context.Context) (trust.InstallState, error) {
	if r.agent != nil {
		generation, held, err := r.agent.tx.EnrollmentInstallState(ctx)
		return trust.InstallState{Writer: trust.Signer, Generation: generation, Held: held}, err
	}
	generation, held, err := r.enrollment.Installation(ctx)
	return trust.InstallState{Writer: trust.Signer, Generation: generation, Held: held}, err
}

func (r registryTx) Token(context.Context) (trust.Token, error) {
	if r.enrollment == nil {
		return trust.Token{}, trust.ErrDenied
	}
	return trust.Token{
		Writer: trust.API, EnrollmentID: r.row.ID, Scope: r.scope(), IssuedAt: r.row.IssuedAt, ExpiresAt: r.row.ExpiresAt,
		Used: r.row.Used, Revoked: r.row.Revoked || r.row.Phase != "Pending",
	}, nil
}

func (r registryTx) request() (trust.Request, error) {
	if r.enrollment == nil || !r.row.Used || len(r.row.SealKey) != 32 {
		return trust.Request{}, trust.ErrDenied
	}
	csr, err := x509.ParseCertificateRequest(r.row.CSR)
	if err != nil || csr.CheckSignature() != nil || r.row.CSRDigest != sha256.Sum256(r.row.CSR) {
		return trust.Request{}, trust.ErrDenied
	}
	key, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || len(key) != 32 {
		return trust.Request{}, trust.ErrDenied
	}
	return trust.Request{
		Writer: trust.Signer, ID: r.row.ID, Scope: r.scope(), CSRDigest: r.row.CSRDigest, CSR: r.row.CSR,
		IdentityKey: [32]byte(key), Seal: trust.Seal{ID: sha256.Sum256(r.row.SealKey), PublicKey: [32]byte(r.row.SealKey)},
		ExpiresAt: r.row.ExpiresAt,
	}, nil
}

func (r registryTx) ApprovedRequest(ctx context.Context) (trust.Approval, trust.Request, error) {
	request, err := r.request()
	if err != nil || r.row.Phase != "Approved" || r.row.Revoked || r.row.Agent != (work.ID{}) {
		return trust.Approval{}, trust.Request{}, trust.ErrDenied
	}
	row, err := r.enrollment.Approval(ctx, r.row)
	if err != nil {
		return trust.Approval{}, trust.Request{}, err
	}
	// Only a first enrollment reaches this point (r.row.Agent is zero), so no quarantine incident can be part of the intent.
	if row.Intent != trust.EnrollmentApprovalDigest(r.row.ID, r.row.Org, request.CSRDigest, work.ID{}) {
		return trust.Approval{}, trust.Request{}, trust.ErrDenied
	}
	approver, err := model.NewSubject(model.SubjectID(row.Approver), model.SubjectHuman)
	if err != nil {
		return trust.Approval{}, trust.Request{}, err
	}
	return trust.Approval{
		Writer: trust.API, EnrollmentID: r.row.ID, OperationID: model.OperationID(r.row.ID), AgentID: r.row.ID, Scope: r.scope(),
		CSRDigest: row.CSR, Approver: approver, MFAChallengeID: ports.ChallengeID(row.MFA), MFAConsumedAt: row.ConsumedAt,
	}, request, nil
}

func (r registryTx) EnrollmentStatus(ctx context.Context) (trust.Request, signer.EnrollmentStatus, error) {
	request, err := r.request()
	if err != nil {
		return request, signer.EnrollmentStatus{}, err
	}
	result := signer.EnrollmentStatus{
		Phase: signer.EnrollmentPending, TrustGeneration: request.Scope.TrustGeneration, DeliveryKeyID: request.Seal.ID,
	}
	switch {
	case r.row.Revoked || r.row.Phase == "Denied":
		result.Phase = signer.EnrollmentDenied
	case r.row.Agent != (work.ID{}):
		cert, generation, err := r.enrollment.IssuedCertificate(ctx)
		if err != nil {
			return request, result, err
		}
		result.Phase, result.AgentID, result.EnrollmentGeneration = signer.EnrollmentIssued, r.row.Agent, work.Generation(generation)
		result.Certificate = ports.Certificate{ChainDER: cert.Chain, ExpiresAt: cert.ExpiresAt}
	case !r.now.Before(r.row.ExpiresAt) || r.row.Phase == "Expired":
		result.Phase = signer.EnrollmentExpired
	case r.row.Phase == "Approved":
		result.Approval = ports.EnrollmentRef{OperationID: model.OperationID(r.row.ID), NodeID: r.row.ID, OrganizationID: r.row.Org}
	}
	return request, result, nil
}

func (r registryTx) Challenge(ctx context.Context, id work.ID) (signer.Challenge, error) {
	if r.agent != nil {
		return r.agent.Challenge(ctx, id)
	}
	row, err := r.enrollment.Challenge(ctx, id)
	if err != nil {
		return signer.Challenge{}, err
	}
	if r.authority.replacement.ChallengeNonceMAC(id, row.Nonce) != row.NonceMAC {
		return signer.Challenge{}, trust.ErrDenied
	}
	return signer.Challenge{
		ID: id, Scope: r.scope(), EnrollmentID: r.row.ID, Mode: agentwire.SealEnroll,
		IdentityKey: row.IdentityKey, TokenDigest: row.Token, CSRDigest: row.CSR,
		Nonce: row.Nonce, ExpiresAt: row.ExpiresAt, Consumed: row.Consumed,
	}, nil
}

func (r registryTx) PutChallenge(ctx context.Context, c signer.Challenge) error {
	if r.agent != nil {
		return r.agent.PutChallenge(ctx, c)
	}
	return r.enrollment.PutChallenge(ctx, postgres.EnrollmentChallengeRow{
		ID: c.ID, Nonce: c.Nonce, NonceMAC: r.authority.replacement.ChallengeNonceMAC(c.ID, c.Nonce),
		CSR: c.CSRDigest, IdentityKey: c.IdentityKey, Token: c.TokenDigest, ExpiresAt: c.ExpiresAt,
	})
}

func (r registryTx) SealingKeyUsed(ctx context.Context, key work.Digest) (bool, error) {
	if r.agent != nil {
		return r.agent.SealingKeyUsed(ctx, key)
	}
	return r.enrollment.SealingKeyUsed(ctx, key)
}

func (r registryTx) AcceptEnrollment(ctx context.Context, req trust.Request, challenge work.ID) error {
	if r.enrollment == nil {
		return trust.ErrDenied
	}
	return r.enrollment.Accept(ctx, challenge, req.CSR, req.CSRDigest[:], req.Seal.PublicKey[:])
}

func (r registryTx) SaveIdentity(ctx context.Context, node trust.Identity, seal *trust.Seal, result *signer.ReplacementResult) error {
	if r.agent != nil {
		return r.agent.SaveIdentity(ctx, node, seal, result)
	}
	if seal == nil || result != nil || node.AgentID != r.row.ID || node.EnrollmentGeneration != 1 {
		return trust.ErrDenied
	}
	certs, err := x509.ParseCertificates(node.Current.ChainDER)
	if err != nil || len(certs) == 0 {
		return trust.ErrDenied
	}
	fingerprint := sha256.Sum256(node.PublicKey[:])
	return r.enrollment.Issue(ctx, r.row, fingerprint[:], seal.PublicKey[:], seal.ID[:], postgres.AgentCertificateRow{
		Chain: node.Current.ChainDER, Serial: certs[0].SerialNumber.Bytes(), IssuedAt: node.Current.IssuedAt, ExpiresAt: node.Current.ExpiresAt,
	})
}

func (r registryTx) ApprovedRotation(ctx context.Context, slot work.ID) (trust.RotationApproval, error) {
	if r.agent == nil {
		return trust.RotationApproval{}, trust.ErrDenied
	}
	return r.agent.ApprovedRotation(ctx, slot)
}

func (r registryTx) ApprovedReturn(ctx context.Context, ref ports.EnrollmentRef) (trust.Approval, error) {
	if r.agent == nil {
		return trust.Approval{}, trust.ErrDenied
	}
	return r.agent.ApprovedReturn(ctx, ref)
}

func (r registryTx) Identity(ctx context.Context) (trust.Writer, trust.Identity, error) {
	if r.agent == nil {
		return 0, trust.Identity{}, trust.ErrDenied
	}
	node := r.agent.node
	pending, err := r.agent.tx.PendingCertificate(ctx, r.agent.row)
	if err != nil {
		return 0, trust.Identity{}, err
	}
	node.Pending, err = r.agent.nodeCertificate(pending)
	return trust.Signer, node, err
}

func (r registryTx) CurrentReportSession(ctx context.Context) (signer.ReportSession, error) {
	if r.agent == nil {
		return signer.ReportSession{}, trust.ErrDenied
	}
	p := r.agent
	row, err := p.tx.Checkpoint(ctx, p.row)
	if err != nil {
		return signer.ReportSession{}, err
	}
	return signer.ReportSession{
		Writer: trust.Signer, TargetID: p.row.Target, KeyID: hex.EncodeToString(p.row.KeyFingerprint[:]),
		Challenge: ports.SessionChallenge(work.SessionChallenge(row.Session)),
		Ref: ports.AgentSessionRef{AgentID: p.scope.Agent, SessionID: row.Session,
			TrustGeneration: p.node.TrustGeneration, EnrollmentGeneration: p.node.EnrollmentGeneration},
	}, nil
}

func (r registryTx) RecordRenewal(ctx context.Context, node trust.Identity, event signer.RenewalEvent) error {
	if r.agent == nil {
		return trust.ErrDenied
	}
	return r.agent.recordRenewal(ctx, node, event)
}
