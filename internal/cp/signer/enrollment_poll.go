package signer

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

type EnrollmentReceipt struct {
	EnrollmentID  work.ID
	PollChallenge work.Digest
	ExpiresAt     time.Time
}

type EnrollmentPhase uint8

const (
	EnrollmentPending EnrollmentPhase = iota + 1
	EnrollmentIssued
	EnrollmentDenied
	EnrollmentExpired
)

type EnrollmentStatus struct {
	EnrollmentReceipt
	Phase                                 EnrollmentPhase
	AgentID                               work.ID
	EnrollmentGeneration, TrustGeneration work.Generation
	Certificate                           ports.Certificate
	DeliveryKeyID                         work.Digest
	Approval                              ports.EnrollmentRef
}

// The challenge authenticates the organization before a poll can start a tenant transaction.
func (r *Registry) pollChallenge(org, enrollment work.ID) work.Digest {
	material := append([]byte("codename.agent.v1/poll-challenge/2\x00"), org[:]...)
	material = append(material, enrollment[:]...)
	mac := mac256(r.challengeKey[:], material)
	var challenge work.Digest
	copy(challenge[:len(org)], org[:])
	copy(challenge[len(org):], mac[:len(challenge)-len(org)])
	return challenge
}

func (r *Registry) enrollmentReceipt(request trust.Request) EnrollmentReceipt {
	return EnrollmentReceipt{EnrollmentID: request.ID, ExpiresAt: request.ExpiresAt,
		PollChallenge: r.pollChallenge(request.Scope.OrganizationID, request.ID)}
}

func (r *Registry) PollEnrollment(ctx context.Context, input ports.SignedReport) (EnrollmentStatus, error) {
	raw := ports.WirePayload(input).Bytes()
	if len(raw) > 1<<10 {
		return EnrollmentStatus{}, trust.ErrDenied
	}
	proof, err := workcodec.DecodeEnrollmentPoll(raw)
	if err != nil {
		return EnrollmentStatus{}, trust.ErrDenied
	}
	org := work.ID(proof.Challenge[:len(work.ID{})])
	expected := r.pollChallenge(org, proof.EnrollmentID)
	if org == (work.ID{}) || subtle.ConstantTimeCompare(proof.Challenge[:], expected[:]) != 1 {
		return EnrollmentStatus{}, trust.ErrDenied
	}
	var result EnrollmentStatus
	err = r.store.InRegistration(ctx, RegistrationLookup{OrganizationID: org, EnrollmentID: proof.EnrollmentID}, func(ctx context.Context, tx RegistrationTx) error {
		request, status, err := tx.EnrollmentStatus(ctx)
		if err != nil {
			return err
		}
		receipt := r.enrollmentReceipt(request)
		if request.Writer != trust.Signer || request.ID != proof.EnrollmentID || request.Scope.OrganizationID != org ||
			request.IdentityKey == ([32]byte{}) || request.CSRDigest == (work.Digest{}) ||
			!verifySignature(request.IdentityKey, proof.Evidence) {
			return trust.ErrDenied
		}
		if status.Approval != (ports.EnrollmentRef{}) {
			certificate, err := r.issueApprovedIdentity(ctx, tx, status.Approval, ports.KeyProof(secretvalue.New(request.CSR)), r.clock.Now())
			if err != nil {
				return err
			}
			status.Phase, status.Certificate = EnrollmentIssued, certificate
			status.AgentID, status.EnrollmentGeneration = status.Approval.NodeID, 1
			status.Approval = ports.EnrollmentRef{}
		}
		status.EnrollmentReceipt = receipt
		result = status
		return nil
	})
	if err != nil {
		return EnrollmentStatus{}, err
	}
	return result, nil
}
