package ports

import (
	"context"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type IdentityQuarantineRef struct {
	InstallationID, OrganizationID, AgentID ID
	EnrollmentGeneration, TrustGeneration   work.Generation
}

type IdentityQuarantineChecker func(context.Context, IdentityQuarantineRef) (bool, error)

type IdentityConnection struct {
	CertificateFingerprint Digest
	Address                netip.Addr
}

type IdentityQuarantine struct {
	ID            ID
	Ref           IdentityQuarantineRef
	Previous, New IdentityConnection
	DetectedAt    time.Time
}

type IdentityQuarantineRelease struct {
	Ref               IdentityQuarantineRef
	DetectedAt        time.Time
	OperationID       OperationID
	Approver          Principal
	ConsumedChallenge ChallengeID
	ChallengeUsedAt   time.Time
}

// IdentityQuarantineIngress is the authority available to the gateway over
// authenticated IPC. Recording is idempotent while an incident remains active.
type IdentityQuarantineIngress interface {
	ActiveQuarantine(context.Context, IdentityQuarantineRef) (IdentityQuarantine, bool, error)
	RecordQuarantine(context.Context, IdentityQuarantine) error
}

// IdentityQuarantineReview is the operator path. Release must check the active
// incident and consume action-bound human approval in the same transaction.
type IdentityQuarantineReview interface {
	ActiveQuarantine(context.Context, IdentityQuarantineRef) (IdentityQuarantine, bool, error)
	ReleaseQuarantine(context.Context, IdentityQuarantineRelease) error
}
