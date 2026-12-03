package signer

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (r *Registry) IssueApprovedIdentity(ctx context.Context, ref ports.EnrollmentRef, proof ports.KeyProof) (ports.Certificate, error) {
	var result ports.Certificate
	err := r.store.InRegistration(ctx, RegistrationLookup{Approval: ref}, func(ctx context.Context, tx RegistrationTx) error {
		var err error
		result, err = r.issueApprovedIdentity(ctx, tx, ref, proof, r.clock.Now())
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
}

func (r *Registry) issueApprovedIdentity(ctx context.Context, tx RegistrationTx, ref ports.EnrollmentRef, proof ports.KeyProof, now time.Time) (ports.Certificate, error) {
	approval, request, err := tx.ApprovedRequest(ctx)
	if err != nil {
		return ports.Certificate{}, err
	}
	if !approval.Allows(request, ref, now) {
		return ports.Certificate{}, trust.ErrDenied
	}
	if err := checkInstallation(ctx, tx, request.Scope.TrustGeneration); err != nil {
		return ports.Certificate{}, err
	}
	if err := checkCSRProof(proof, request.IdentityKey, request.CSRDigest); err != nil {
		return ports.Certificate{}, err
	}
	if request.Seal.ID != sha256.Sum256(request.Seal.PublicKey[:]) || request.Seal.PublicKey == ([32]byte{}) {
		return ports.Certificate{}, trust.ErrDenied
	}
	node := trust.Identity{
		Target: request.Scope.Target, AgentID: ref.NodeID, Roles: request.Scope.Roles,
		EnrollmentGeneration: 1, TrustGeneration: request.Scope.TrustGeneration,
		PublicKey: request.IdentityKey, SealingKeyID: request.Seal.ID,
	}
	if err := requireUnusedSeal(ctx, tx, request.Seal.ID); err != nil {
		return ports.Certificate{}, err
	}
	return r.issue(ctx, tx, node, &request.Seal, nil, now)
}

func checkCSRProof(proof ports.KeyProof, identity [32]byte, expected work.Digest) error {
	return proof.Reveal(func(der []byte) error {
		return checkCSR(der, identity, expected)
	})
}

func checkCSR(der []byte, identity [32]byte, expected work.Digest) error {
	key, digest, err := readCSR(der)
	if err != nil || key != identity || (expected != (work.Digest{}) && digest != expected) {
		return trust.ErrDenied
	}
	return nil
}

type ReturnRequest struct {
	Peer            ports.AuthenticatedAgent
	TrustGeneration work.Generation
	Approval        ports.EnrollmentRef
	CSR             ports.KeyProof
	ChallengeID     work.ID
	Seal            SealProof
}

func (r *Registry) BeginReturn(ctx context.Context, peer ports.AuthenticatedAgent, generation work.Generation) (workcodec.SealChallenge, error) {
	var result workcodec.SealChallenge
	err := r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		var err error
		result, err = r.BeginReturnInTx(ctx, tx, node, peer, generation, now)
		return err
	})
	if err != nil {
		return workcodec.SealChallenge{}, err
	}
	return result, nil
}

func (r *ReplacementAuthority) BeginReturnInTx(ctx context.Context, tx ReplacementTx, node trust.Identity, peer ports.AuthenticatedAgent, generation work.Generation, now time.Time) (workcodec.SealChallenge, error) {
	if node.TrustGeneration != generation || !allowsReturn(node, peer, now) {
		return workcodec.SealChallenge{}, trust.ErrDenied
	}
	return r.beginSeal(ctx, tx, existingChallenge(node, workcodec.SealReturn), time.Time{})
}

func allowsReturn(node trust.Identity, peer ports.AuthenticatedAgent, now time.Time) bool {
	return node.EnrollmentGeneration == peer.EnrollmentGeneration &&
		!node.Current.Revoked && !node.Current.ExpiresAt.IsZero() &&
		node.Current.TrustGeneration == node.TrustGeneration && node.Current.EnrollmentGeneration == node.EnrollmentGeneration &&
		!now.Before(node.Current.ExpiresAt) && peer.Peer.CertificateDigest != (work.Digest{}) &&
		peer.Peer.CertificateDigest == node.Current.Fingerprint
}

func existingChallenge(node trust.Identity, mode workcodec.SealMode) Challenge {
	return Challenge{
		Mode: mode, Scope: trust.EnrollmentScope{Target: node.Target, Roles: node.Roles, TrustGeneration: node.TrustGeneration},
		AgentID: node.AgentID, EnrollmentGeneration: node.EnrollmentGeneration,
		IdentityKey: node.PublicKey, CertificateFingerprint: node.Current.Fingerprint, PreviousSealingKeyID: node.SealingKeyID,
	}
}

func (r *Registry) Return(ctx context.Context, input ReturnRequest) (ports.Certificate, error) {
	var result ports.Certificate
	err := r.withIdentityScope(ctx, input.Peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		var err error
		result, err = r.ReturnInTx(ctx, tx, node, input, now)
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
}

func (r *ReplacementAuthority) ReturnInTx(ctx context.Context, tx ReplacementTx, node trust.Identity, input ReturnRequest, now time.Time) (ports.Certificate, error) {
	if node.TrustGeneration != input.TrustGeneration || input.Approval.NodeID != node.AgentID {
		return ports.Certificate{}, trust.ErrDenied
	}
	challenge, err := readChallenge(ctx, tx, input.ChallengeID)
	if err != nil {
		return ports.Certificate{}, err
	}
	if challenge.Consumed {
		return r.replayReturn(node, challenge, input)
	}
	return r.completeReturn(ctx, tx, node, challenge, input, now)
}

// ReturnRequestTx records the proven return of an expired agent for a person to approve.
type ReturnRequestTx interface {
	challengeReader
	// RecordReturnRequest keeps one open request per agent. It returns the open request for the
	// same CSR and sealing key, closes an expired one, and otherwise records a new request.
	RecordReturnRequest(context.Context, ReturnRequestRecord) (work.ID, error)
}

// ReturnRequestRecord is the verified CSR and new sealing key that approveEnrollment approves.
type ReturnRequestRecord struct {
	CSR       []byte
	CSRDigest work.Digest
	Seal      trust.Seal
}

// RequestReturnInTx verifies the return proof of an expired agent that has no approval yet and
// records the request. The caller commits the record and still refuses the return.
func (r *ReplacementAuthority) RequestReturnInTx(ctx context.Context, tx ReturnRequestTx, node trust.Identity, input ReturnRequest, now time.Time) (work.ID, error) {
	if node.TrustGeneration != input.TrustGeneration || !allowsReturn(node, input.Peer, now) ||
		node.EnrollmentGeneration == ^work.Generation(0) {
		return work.ID{}, trust.ErrDenied
	}
	seal, err := r.verifySeal(ctx, tx, existingChallenge(node, workcodec.SealReturn), input.ChallengeID, input.Seal, now)
	if err != nil {
		return work.ID{}, err
	}
	if err := requireUnusedSeal(ctx, tx, seal.ID); err != nil {
		return work.ID{}, err
	}
	record := ReturnRequestRecord{Seal: seal}
	err = input.CSR.Reveal(func(der []byte) error {
		key, digest, err := readCSR(der)
		if err != nil || key != node.PublicKey {
			return trust.ErrDenied
		}
		record.CSR, record.CSRDigest = slices.Clone(der), digest
		return nil
	})
	if err != nil {
		return work.ID{}, err
	}
	return tx.RecordReturnRequest(ctx, record)
}

func (r *ReplacementAuthority) replayReturn(node trust.Identity, challenge Challenge, input ReturnRequest) (ports.Certificate, error) {
	result := challenge.Replacement
	if !challenge.isCurrentReplacement(node, workcodec.SealReturn, input.Seal.KeyID) ||
		node.EnrollmentGeneration-1 != challenge.EnrollmentGeneration ||
		input.Peer.EnrollmentGeneration != challenge.EnrollmentGeneration ||
		input.Peer.Peer.CertificateDigest != challenge.CertificateFingerprint ||
		result.ReturnApproval != input.Approval || result.CSRDigest == (work.Digest{}) || len(result.Certificate.ChainDER) == 0 {
		return ports.Certificate{}, trust.ErrDenied
	}
	if err := checkCSRProof(input.CSR, challenge.IdentityKey, result.CSRDigest); err != nil {
		return ports.Certificate{}, err
	}
	if _, err := r.verifySealProof(challenge, input.Seal); err != nil {
		return ports.Certificate{}, err
	}
	certificate := result.Certificate
	certificate.ChainDER = slices.Clone(certificate.ChainDER)
	return certificate, nil
}

func (r *ReplacementAuthority) completeReturn(ctx context.Context, tx ReplacementTx, node trust.Identity, challenge Challenge, input ReturnRequest, now time.Time) (ports.Certificate, error) {
	if !allowsReturn(node, input.Peer, now) || node.EnrollmentGeneration == ^work.Generation(0) {
		return ports.Certificate{}, trust.ErrDenied
	}
	seal, err := r.checkReplacement(ctx, tx, challenge, existingChallenge(node, workcodec.SealReturn), input.Seal, now)
	if err != nil {
		return ports.Certificate{}, err
	}
	approval, err := tx.ApprovedReturn(ctx, input.Approval)
	if err != nil {
		return ports.Certificate{}, err
	}
	if !approval.AllowsReturn(input.Approval, challenge.Scope, challenge.AgentID, challenge.EnrollmentGeneration,
		challenge.CertificateFingerprint, seal.ID, now) {
		return ports.Certificate{}, trust.ErrDenied
	}
	if err := checkCSRProof(input.CSR, challenge.IdentityKey, approval.CSRDigest); err != nil {
		return ports.Certificate{}, err
	}
	node.EnrollmentGeneration++
	node.Previous, node.Pending = trust.Certificate{}, trust.Certificate{}
	node.SealingKeyID = seal.ID
	result := ReplacementResult{
		ChallengeID: challenge.ID, KeyID: seal.ID, ReturnApproval: input.Approval, CSRDigest: approval.CSRDigest,
	}
	return r.issue(ctx, tx, node, &seal, &result, now)
}

func (r *ReplacementAuthority) checkReplacement(ctx context.Context, tx challengeReader, challenge, expected Challenge, proof SealProof, now time.Time) (trust.Seal, error) {
	seal, err := r.verifyLiveSeal(challenge, expected, proof, now)
	if err != nil {
		return trust.Seal{}, err
	}
	return seal, requireUnusedSeal(ctx, tx, seal.ID)
}

func requireUnusedSeal(ctx context.Context, tx challengeReader, id work.Digest) error {
	used, err := tx.SealingKeyUsed(ctx, id)
	if err != nil {
		return err
	}
	if used {
		return trust.ErrDenied
	}
	return nil
}

func (r *Registry) withIdentity(ctx context.Context, peer ports.AuthenticatedAgent, run func(context.Context, RegistrationTx, trust.Identity, time.Time) error) error {
	return r.withIdentityScope(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if node.EnrollmentGeneration != peer.EnrollmentGeneration {
			return trust.ErrDenied
		}
		return run(ctx, tx, node, now)
	})
}

func (r *Registry) withIdentityScope(ctx context.Context, peer ports.AuthenticatedAgent, run func(context.Context, RegistrationTx, trust.Identity, time.Time) error) error {
	return r.store.InRegistration(ctx, RegistrationLookup{Agent: peer.Peer}, func(ctx context.Context, tx RegistrationTx) error {
		writer, node, err := tx.Identity(ctx)
		if err != nil {
			return err
		}
		p := peer.Peer
		if !writer.Trusted() || !node.Active(node.TrustGeneration) || node.AgentID != p.AgentID || node.TargetID != p.TargetID ||
			node.InstallationID != p.InstallationID || node.OrganizationID != p.OrganizationID ||
			!trust.SameRoles(node.Roles, peer.Roles) {
			return trust.ErrDenied
		}
		if err := checkInstallation(ctx, tx, node.TrustGeneration); err != nil {
			return err
		}
		return run(ctx, tx, node, r.clock.Now())
	})
}

func (r *ReplacementAuthority) issue(ctx context.Context, tx ReplacementTx, node trust.Identity, seal *trust.Seal, result *ReplacementResult, now time.Time) (ports.Certificate, error) {
	certificate, err := issueCertificate(r.ca, node, now)
	if err != nil {
		return ports.Certificate{}, err
	}
	node.Current = certificate
	if result != nil {
		result.Certificate = certificate.Certificate
	}
	if err := tx.SaveIdentity(ctx, node, seal, result); err != nil {
		return ports.Certificate{}, err
	}
	return certificate.Certificate, nil
}

func (r *Registry) AuthorizePeer(ctx context.Context, peer ports.AuthenticatedAgent) error {
	return r.withIdentity(ctx, peer, func(_ context.Context, _ RegistrationTx, node trust.Identity, now time.Time) error {
		if !node.Authorizes(peer, node.TrustGeneration, now, true) && !node.PendingAuthorizes(peer, now) {
			return trust.ErrDenied
		}
		return nil
	})
}
