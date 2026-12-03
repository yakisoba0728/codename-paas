package signer

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (r *Registry) IssueApprovedIdentity(ctx context.Context, ref ports.EnrollmentRef, proof ports.KeyProof) (ports.Certificate, error) {
	var result ports.Certificate
	err := r.store.InRegistration(ctx, RegistrationLookup{Approval: ref}, func(ctx context.Context, tx RegistrationTx) error {
		approval, request, err := tx.ApprovedRequest(ctx)
		if err != nil {
			return err
		}
		now := r.clock.Now()
		if !approval.Allows(request, ref, now) {
			return trust.ErrDenied
		}
		if err := checkInstallation(ctx, tx, request.Scope.TrustGeneration); err != nil {
			return err
		}
		if err := checkCSRProof(proof, request.IdentityKey, request.CSRDigest); err != nil {
			return err
		}
		if request.Seal.ID != sha256.Sum256(request.Seal.PublicKey[:]) || request.Seal.PublicKey == ([32]byte{}) {
			return trust.ErrDenied
		}
		node := trust.Identity{
			Target: request.Scope.Target, AgentID: ref.NodeID, Roles: request.Scope.Roles,
			EnrollmentGeneration: 1, TrustGeneration: request.Scope.TrustGeneration,
			PublicKey: request.IdentityKey, SealingKeyID: request.Seal.ID,
		}
		if err := requireUnusedSeal(ctx, tx, request.Seal.ID); err != nil {
			return err
		}
		result, err = r.issue(ctx, tx, node, &request.Seal, work.ID{}, now)
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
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

func (r *Registry) Renew(ctx context.Context, peer ports.AuthenticatedAgent, input ports.SignedReport) (ports.Certificate, error) {
	raw := ports.WirePayload(input).Bytes()
	if len(raw) > 16<<10 {
		return ports.Certificate{}, trust.ErrDenied
	}
	proof, err := workcodec.DecodeRenewalProof(raw)
	if err != nil {
		return ports.Certificate{}, trust.ErrDenied
	}
	var result ports.Certificate
	err = r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if !node.Authorizes(peer, node.TrustGeneration, now, false) ||
			now.Before(node.Current.IssuedAt.Add(node.Current.ExpiresAt.Sub(node.Current.IssuedAt)/2)) ||
			proof.EnrollmentGeneration != node.EnrollmentGeneration || proof.TrustGeneration != node.TrustGeneration {
			return trust.ErrDenied
		}
		session, err := tx.CurrentReportSession(ctx)
		if err != nil {
			return err
		}
		if !verifyReportProof(node, session, proof.Report) {
			return trust.ErrDenied
		}
		if err := checkCSR(proof.CSR, node.PublicKey, work.Digest{}); err != nil {
			return err
		}
		node.Previous = node.Current
		node.Previous.OverlapUntil = now.Add(trust.RenewalOverlap)
		result, err = r.issue(ctx, tx, node, nil, work.ID{}, now)
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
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
	return r.beginExistingSeal(ctx, peer, generation, workcodec.SealReturn)
}

func (r *Registry) BeginRotation(ctx context.Context, peer ports.AuthenticatedAgent, generation work.Generation) (workcodec.SealChallenge, error) {
	return r.beginExistingSeal(ctx, peer, generation, workcodec.SealRotate)
}

func (r *Registry) beginExistingSeal(ctx context.Context, peer ports.AuthenticatedAgent, generation work.Generation, mode workcodec.SealMode) (workcodec.SealChallenge, error) {
	var result workcodec.SealChallenge
	err := r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if node.TrustGeneration != generation || !allowsSeal(node, peer, mode, now) {
			return trust.ErrDenied
		}
		var err error
		result, err = r.beginSeal(ctx, tx, existingChallenge(node, mode), time.Time{})
		return err
	})
	if err != nil {
		return workcodec.SealChallenge{}, err
	}
	return result, nil
}

func allowsSeal(node trust.Identity, peer ports.AuthenticatedAgent, mode workcodec.SealMode, now time.Time) bool {
	if mode == workcodec.SealRotate {
		return node.Authorizes(peer, node.TrustGeneration, now, false)
	}
	return !node.Current.Revoked && !node.Current.ExpiresAt.IsZero() &&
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
	err := r.withIdentity(ctx, input.Peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		mode := workcodec.SealReturn
		if node.TrustGeneration != input.TrustGeneration || !allowsSeal(node, input.Peer, mode, now) || node.EnrollmentGeneration == ^work.Generation(0) ||
			input.Approval.NodeID != node.AgentID {
			return trust.ErrDenied
		}
		challenge := existingChallenge(node, mode)
		seal, err := r.checkReplacement(ctx, tx, challenge, input.ChallengeID, input.Seal, now)
		if err != nil {
			return err
		}
		if err := checkReturnApproval(ctx, tx, input, challenge, seal, now); err != nil {
			return err
		}
		node.EnrollmentGeneration++
		node.Previous = trust.Certificate{}
		node.SealingKeyID = seal.ID
		result, err = r.issue(ctx, tx, node, &seal, input.ChallengeID, now)
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
}

func checkReturnApproval(ctx context.Context, tx RegistrationTx, input ReturnRequest, challenge Challenge, seal trust.Seal, now time.Time) error {
	approval, err := tx.ApprovedReturn(ctx, input.Approval)
	if err != nil {
		return err
	}
	if !approval.AllowsReturn(input.Approval, challenge.Scope, challenge.AgentID, challenge.EnrollmentGeneration,
		challenge.CertificateFingerprint, seal.ID, now) {
		return trust.ErrDenied
	}
	return checkCSRProof(input.CSR, challenge.IdentityKey, approval.CSRDigest)
}

func (r *Registry) RotateSeal(ctx context.Context, peer ports.AuthenticatedAgent, generation work.Generation, id work.ID, proof SealProof) (work.Digest, error) {
	var result work.Digest
	err := r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		mode := workcodec.SealRotate
		if node.TrustGeneration != generation || !allowsSeal(node, peer, mode, now) {
			return trust.ErrDenied
		}
		seal, err := r.checkReplacement(ctx, tx, existingChallenge(node, mode), id, proof, now)
		if err != nil {
			return err
		}
		node.SealingKeyID = seal.ID
		result = seal.ID
		return tx.SaveIdentity(ctx, node, &seal, id)
	})
	if err != nil {
		return work.Digest{}, err
	}
	return result, nil
}

func (r *Registry) checkReplacement(ctx context.Context, tx RegistrationTx, challenge Challenge, id work.ID, proof SealProof, now time.Time) (trust.Seal, error) {
	seal, err := r.verifySeal(ctx, tx, challenge, id, proof, now)
	if err != nil {
		return trust.Seal{}, err
	}
	return seal, requireUnusedSeal(ctx, tx, seal.ID)
}

func requireUnusedSeal(ctx context.Context, tx RegistrationTx, id work.Digest) error {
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
	return r.store.InRegistration(ctx, RegistrationLookup{Agent: peer.Peer}, func(ctx context.Context, tx RegistrationTx) error {
		writer, node, err := tx.Identity(ctx)
		if err != nil {
			return err
		}
		p := peer.Peer
		if !writer.Trusted() || !node.Active(node.TrustGeneration) || node.AgentID != p.AgentID || node.TargetID != p.TargetID ||
			node.InstallationID != p.InstallationID || node.OrganizationID != p.OrganizationID ||
			node.EnrollmentGeneration != peer.EnrollmentGeneration || !trust.SameRoles(node.Roles, peer.Roles) {
			return trust.ErrDenied
		}
		if err := checkInstallation(ctx, tx, node.TrustGeneration); err != nil {
			return err
		}
		return run(ctx, tx, node, r.clock.Now())
	})
}

func (r *Registry) issue(ctx context.Context, tx RegistrationTx, node trust.Identity, seal *trust.Seal, challenge work.ID, now time.Time) (ports.Certificate, error) {
	p := ports.PeerIdentity{InstallationID: node.InstallationID, OrganizationID: node.OrganizationID, AgentID: node.AgentID, TargetID: node.TargetID}
	certificate, digest, err := r.ca.Issue(p, node.EnrollmentGeneration, node.TrustGeneration, node.PublicKey, now, now.Add(trust.CertificateLifetime))
	if err != nil {
		return ports.Certificate{}, err
	}
	node.Current = trust.Certificate{
		Certificate: certificate, Fingerprint: digest, IssuedAt: now.Truncate(time.Second),
		EnrollmentGeneration: node.EnrollmentGeneration, TrustGeneration: node.TrustGeneration,
	}
	if err := tx.SaveIdentity(ctx, node, seal, challenge); err != nil {
		return ports.Certificate{}, err
	}
	return certificate, nil
}

func (r *Registry) AuthorizePeer(ctx context.Context, peer ports.AuthenticatedAgent) error {
	return r.withIdentity(ctx, peer, func(_ context.Context, _ RegistrationTx, node trust.Identity, now time.Time) error {
		if !node.Authorizes(peer, node.TrustGeneration, now, true) {
			return trust.ErrDenied
		}
		return nil
	})
}
