package trust

import (
	"crypto/sha256"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type EnrollmentScope struct {
	Target
	Roles           []work.AgentRole
	TrustGeneration work.Generation
}

func (s EnrollmentScope) Matches(other EnrollmentScope) bool {
	return s.Valid() && s.Target == other.Target &&
		s.TrustGeneration != 0 && s.TrustGeneration == other.TrustGeneration &&
		SameRoles(s.Roles, other.Roles)
}

type Token struct {
	Writer              Writer
	EnrollmentID        work.ID
	Scope               EnrollmentScope
	IssuedAt, ExpiresAt time.Time
	Used, Revoked       bool
}

func (t Token) Allows(scope EnrollmentScope, now time.Time) bool {
	return t.Writer == API && t.EnrollmentID != (work.ID{}) && !t.Used && !t.Revoked &&
		!now.Before(t.IssuedAt) && now.Before(t.ExpiresAt) &&
		t.ExpiresAt.Sub(t.IssuedAt) <= TokenLifetime && t.Scope.Matches(scope)
}

type Request struct {
	Writer      Writer
	ID          work.ID
	Scope       EnrollmentScope
	CSRDigest   work.Digest
	CSR         []byte
	IdentityKey [32]byte
	Seal        Seal
	ExpiresAt   time.Time
}

type Approval struct {
	MFAConsumedAt                        time.Time
	Writer                               Writer
	EnrollmentID                         work.ID
	OperationID                          ports.OperationID
	AgentID                              work.ID
	Scope                                EnrollmentScope
	CSRDigest                            work.Digest
	EnrollmentGeneration                 work.Generation
	CertificateFingerprint, SealingKeyID work.Digest
	Approver                             ports.Principal
	MFAChallengeID                       ports.ChallengeID
	Revoked                              bool
}

func (a Approval) Allows(req Request, ref ports.EnrollmentRef, now time.Time) bool {
	return req.Writer == Signer && a.Writer == API && !a.Revoked &&
		a.Approver.Valid() && a.Approver.Kind() == model.SubjectHuman && !a.MFAConsumedAt.IsZero() && !now.Before(a.MFAConsumedAt) &&
		a.MFAChallengeID != (ports.ChallengeID{}) &&
		a.EnrollmentID != (work.ID{}) && a.EnrollmentID == req.ID &&
		a.OperationID != (ports.OperationID{}) && a.OperationID == ref.OperationID &&
		a.AgentID != (work.ID{}) && a.AgentID == ref.NodeID &&
		a.Scope.Matches(req.Scope) && req.CSRDigest != (work.Digest{}) &&
		a.CSRDigest == req.CSRDigest && now.Before(req.ExpiresAt)
}

func (a Approval) AllowsReturn(ref ports.EnrollmentRef, scope EnrollmentScope, agent work.ID, generation work.Generation, fingerprint, seal work.Digest, now time.Time) bool {
	return a.Writer == API && !a.Revoked && a.Approver.Valid() && a.Approver.Kind() == model.SubjectHuman &&
		!a.MFAConsumedAt.IsZero() && !now.Before(a.MFAConsumedAt) &&
		a.MFAChallengeID != (ports.ChallengeID{}) && a.OperationID != (ports.OperationID{}) && a.EnrollmentID != (work.ID{}) &&
		a.OperationID == ref.OperationID && a.AgentID == agent && a.AgentID == ref.NodeID &&
		a.Scope.Matches(scope) && a.EnrollmentGeneration == generation && a.CertificateFingerprint == fingerprint &&
		a.SealingKeyID == seal && a.CSRDigest != (work.Digest{})
}

// EnrollmentApprovalDigest is the intent digest that the human step-up of approveEnrollment binds. The approving client
// computes it from what it has checked: the organization and enrollment in the request path, the CSR fingerprint it
// compared with the node, and the quarantine incident it confirmed (zero when there is none). The API derives the same
// value from the request before it consumes the proof, and the signer recomputes it from the enrollment row before it
// issues, so neither the API nor the client can bind a proof to another enrollment, CSR, incident or organization.
// The installation is already part of the step-up binding.
func EnrollmentApprovalDigest(enrollment, organization work.ID, csr work.Digest, incident work.ID) work.Digest {
	body := append([]byte("codename/approveEnrollment/v1\x00"), enrollment[:]...)
	body = append(body, organization[:]...)
	body = append(body, csr[:]...)
	return sha256.Sum256(append(body, incident[:]...))
}
