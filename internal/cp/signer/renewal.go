package signer

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

type RenewalEvent uint8

const (
	RenewalIssued RenewalEvent = iota + 1
	RenewalReclaimed
	RenewalActivated
)

func (r *Registry) Renew(ctx context.Context, peer ports.AuthenticatedAgent, input ports.SignedReport) (ports.Certificate, error) {
	proof, err := decodeRenewalProof(input)
	if err != nil {
		return ports.Certificate{}, err
	}
	var result ports.Certificate
	err = r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if !renewalMatches(node, peer, proof, now) {
			return trust.ErrDenied
		}
		session, err := tx.CurrentReportSession(ctx)
		if err != nil {
			return err
		}
		if err := verifyRenewalEvidence(node, session, proof); err != nil {
			return err
		}
		result, err = r.renew(ctx, tx, node, now)
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
}

// RenewCertificate checks the same evidence for the signer transaction serving the operating stream.
func RenewCertificate(ca Authority, peer ports.AuthenticatedAgent, input ports.SignedReport, node trust.Identity, session ReportSession, now time.Time) (trust.Certificate, RenewalEvent, error) {
	proof, err := decodeRenewalProof(input)
	if ca == nil || err != nil || !renewalMatches(node, peer, proof, now) {
		return trust.Certificate{}, 0, trust.ErrDenied
	}
	if err := verifyRenewalEvidence(node, session, proof); err != nil {
		return trust.Certificate{}, 0, err
	}
	return pendingRenewal(ca, node, now)
}

func decodeRenewalProof(input ports.SignedReport) (workcodec.RenewalProof, error) {
	raw := ports.WirePayload(input).Bytes()
	if len(raw) > 16<<10 {
		return workcodec.RenewalProof{}, trust.ErrDenied
	}
	proof, err := workcodec.DecodeRenewalProof(raw)
	if err != nil {
		return workcodec.RenewalProof{}, trust.ErrDenied
	}
	return proof, nil
}

func renewalMatches(node trust.Identity, peer ports.AuthenticatedAgent, proof workcodec.RenewalProof, now time.Time) bool {
	return node.Authorizes(peer, node.TrustGeneration, now, false) &&
		!now.Before(node.Current.IssuedAt.Add(node.Current.ExpiresAt.Sub(node.Current.IssuedAt)/2)) &&
		proof.EnrollmentGeneration == node.EnrollmentGeneration && proof.TrustGeneration == node.TrustGeneration
}

func verifyRenewalEvidence(node trust.Identity, session ReportSession, proof workcodec.RenewalProof) error {
	if !verifyReportProof(node, session, proof.Report) {
		return trust.ErrDenied
	}
	return checkCSR(proof.CSR, node.PublicKey, work.Digest{})
}

func (r *Registry) renew(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) (ports.Certificate, error) {
	pending, event, err := pendingRenewal(r.ca, node, now)
	if err != nil {
		return ports.Certificate{}, err
	}
	node.Pending = pending
	return pending.Certificate, tx.RecordRenewal(ctx, node, event)
}

func pendingRenewal(ca Authority, node trust.Identity, now time.Time) (trust.Certificate, RenewalEvent, error) {
	pending := node.Pending
	if pending.Revoked || (pending.Fingerprint != (work.Digest{}) &&
		(pending.EnrollmentGeneration != node.EnrollmentGeneration || pending.TrustGeneration != node.TrustGeneration)) {
		return trust.Certificate{}, 0, trust.ErrDenied
	}
	if pending.Fingerprint != (work.Digest{}) && now.Before(pending.ExpiresAt) {
		return pending, RenewalReclaimed, nil
	}
	pending, err := issueCertificate(ca, node, now)
	return pending, RenewalIssued, err
}

// ConfirmRenewalHello runs after the signer has verified the candidate's session hello and journal proof.
func (r *Registry) ConfirmRenewalHello(ctx context.Context, peer ports.AuthenticatedAgent) error {
	return r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if node.Authorizes(peer, node.TrustGeneration, now, true) {
			return nil
		}
		if !node.PendingAuthorizes(peer, now) {
			return trust.ErrDenied
		}
		node.Previous, node.Current, node.Pending = node.Current, node.Pending, trust.Certificate{}
		node.Previous.OverlapUntil = now.Add(trust.RenewalOverlap)
		return tx.RecordRenewal(ctx, node, RenewalActivated)
	})
}

func issueCertificate(ca Authority, node trust.Identity, now time.Time) (trust.Certificate, error) {
	p := ports.PeerIdentity{InstallationID: node.InstallationID, OrganizationID: node.OrganizationID, AgentID: node.AgentID, TargetID: node.TargetID}
	certificate, digest, err := ca.Issue(p, node.EnrollmentGeneration, node.TrustGeneration, node.PublicKey, now, now.Add(trust.CertificateLifetime))
	if err != nil {
		return trust.Certificate{}, err
	}
	return trust.Certificate{
		Certificate: certificate, Fingerprint: digest, IssuedAt: now.Truncate(time.Second),
		EnrollmentGeneration: node.EnrollmentGeneration, TrustGeneration: node.TrustGeneration,
	}, nil
}
