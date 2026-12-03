package trust

import (
	"errors"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	TokenLifetime       = 10 * time.Minute
	ChallengeLifetime   = time.Minute
	CertificateLifetime = 24 * time.Hour
	RenewalOverlap      = 30 * time.Second
	// ReturnRequestLifetime bounds how long an expired agent's recorded return request stays approvable.
	ReturnRequestLifetime = 24 * time.Hour
)

var (
	ErrDenied           = errors.New("trust evidence denied")
	ErrHistoryRegressed = errors.New("cp-history-regressed")
)

type Writer uint8

const (
	API Writer = iota + 1
	Signer
	Recovery
)

func (w Writer) Trusted() bool { return w == API || w == Signer || w == Recovery }

type Target struct {
	InstallationID, OrganizationID, TargetID work.ID
	Kind                                     TargetKind
}

type TargetKind uint8

const (
	Server TargetKind = iota + 1
	Cluster
)

func (t Target) Valid() bool {
	return t.InstallationID != (work.ID{}) && t.OrganizationID != (work.ID{}) &&
		t.TargetID != (work.ID{}) && (t.Kind == Server || t.Kind == Cluster)
}

type Identity struct {
	Target
	AgentID                               work.ID
	Roles                                 []work.AgentRole
	EnrollmentGeneration, TrustGeneration work.Generation
	PublicKey                             [32]byte
	SealingKeyID                          work.Digest
	Current, Previous, Pending            Certificate
	Revoked, Quarantined                  bool
}

type Certificate struct {
	EnrollmentGeneration, TrustGeneration work.Generation
	ports.Certificate
	Fingerprint  work.Digest
	IssuedAt     time.Time
	OverlapUntil time.Time
	Revoked      bool
}

func (i Identity) Active(generation work.Generation) bool {
	return i.Valid() && i.AgentID != (work.ID{}) &&
		i.EnrollmentGeneration != 0 && generation != 0 && i.TrustGeneration == generation &&
		i.PublicKey != ([32]byte{}) && i.SealingKeyID != (work.Digest{}) &&
		!i.Revoked && !i.Quarantined
}

func (i Identity) Authorizes(peer ports.AuthenticatedAgent, generation work.Generation, now time.Time, overlap bool) bool {
	p := peer.Peer
	if !i.Active(generation) || i.AgentID != p.AgentID || i.TargetID != p.TargetID ||
		i.InstallationID != p.InstallationID || i.OrganizationID != p.OrganizationID ||
		i.EnrollmentGeneration != peer.EnrollmentGeneration || !SameRoles(i.Roles, peer.Roles) {
		return false
	}
	if i.CurrentValidAt(now) && p.CertificateDigest == i.Current.Fingerprint {
		return true
	}
	return overlap && i.Previous.validAt(now, i.EnrollmentGeneration, i.TrustGeneration) && now.Before(i.Previous.OverlapUntil) &&
		p.CertificateDigest == i.Previous.Fingerprint
}

func (i Identity) PendingAuthorizes(peer ports.AuthenticatedAgent, now time.Time) bool {
	i.Current = i.Pending
	return i.Authorizes(peer, i.TrustGeneration, now, false)
}

func (i Identity) CurrentValidAt(now time.Time) bool {
	return i.Current.validAt(now, i.EnrollmentGeneration, i.TrustGeneration)
}

func (c Certificate) validAt(now time.Time, enrollment, generation work.Generation) bool {
	return c.Fingerprint != (work.Digest{}) && !c.Revoked &&
		c.EnrollmentGeneration == enrollment && c.TrustGeneration == generation &&
		!now.Before(c.IssuedAt) && now.Before(c.ExpiresAt)
}

func SameRoles(a, b []work.AgentRole) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	var seen [work.RoleClusterConnector + 1]bool
	for _, role := range a {
		if role < work.RoleWorkload || role > work.RoleClusterConnector || seen[role] || !slices.Contains(b, role) {
			return false
		}
		seen[role] = true
	}
	return true
}

type Seal struct {
	ID        work.Digest
	PublicKey [32]byte
}

type InstallState struct {
	Writer     Writer
	Generation work.Generation
	Held       bool
}

func (s InstallState) Check(expected work.Generation) error {
	if !s.Writer.Trusted() || expected == 0 || s.Generation != expected {
		return ErrDenied
	}
	if s.Held {
		return ErrHistoryRegressed
	}
	return nil
}
