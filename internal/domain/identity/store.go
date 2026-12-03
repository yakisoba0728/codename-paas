package identity

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// Store serializes mutable authentication rows through commit. A callback error rolls back all writes.
type Store interface {
	InIdentityTx(context.Context, work.ID, func(context.Context, Rows) error) error
	// InTenant binds identity rows to the existing transaction, including locks on live session and user rows.
	InTenant(ports.TenantTx) (TenantRows, error)
}

// Rows return zero-valued rows for missing lookups. Lookups that precede mutation lock the corresponding rows.
type Rows interface {
	TrustGeneration(context.Context) (work.Generation, error)
	HasOwner(context.Context) (bool, error)
	UserByName(context.Context, string) (User, error)
	User(context.Context, model.SubjectID) (User, error)
	CreateOwner(context.Context, User, []work.Digest) error
	UpdateUser(context.Context, User) error
	// Replacing a bootstrap token also invalidates unfinished setup challenges.
	ReplaceBootstrapToken(context.Context, BootstrapToken) error
	ConsumeBootstrapToken(context.Context, work.Digest, time.Time) (bool, error)
	InsertLoginChallenge(context.Context, LoginChallenge) error
	SetupChallenge(context.Context, model.ChallengeID) (LoginChallenge, error)
	LoginChallenge(context.Context, work.Digest) (LoginChallenge, error)
	DeleteLoginChallenge(context.Context, model.ChallengeID) error
	ConsumeRecoveryCode(context.Context, model.SubjectID, work.Digest, time.Time) (bool, error)
	SessionByMAC(context.Context, work.Digest) (Session, error)
	Session(context.Context, work.ID) (Session, error)
	InsertSession(context.Context, Session) error
	TokenByMAC(context.Context, work.Digest) (TokenRecord, error)
	UpdateSession(context.Context, Session) error
	InsertStepUp(context.Context, StepUp) error
	StepUp(context.Context, model.ChallengeID) (StepUp, error)
	VerifyStepUp(context.Context, StepUp) error
	AppendIdentityEvent(context.Context, audit.IdentityEvent) error
}

type TenantRows interface {
	TrustGeneration(context.Context) (work.Generation, error)
	User(context.Context, model.SubjectID) (User, error)
	Session(context.Context, work.ID) (Session, error)
	StepUpByMAC(context.Context, work.Digest) (StepUp, error)
	ConsumeStepUp(context.Context, model.ChallengeID, work.ID, time.Time, ports.ActionIntent) (bool, error)
	// TokenGrant loads the issuer's current delegation scope under the same lock as the issue or revoke.
	TokenGrant(context.Context, model.SubjectID, model.ScopeRef) (TokenGrant, error)
	InsertToken(context.Context, TokenRecord) error
	TokenForRevoke(context.Context, work.ID) (TokenRecord, error)
	RevokeToken(context.Context, work.ID, time.Time) error
	AppendTokenAudit(context.Context, ports.AuditRecord) error
	ConfirmationByMAC(context.Context, work.Digest) (TokenRecord, error)
	ConsumeConfirmation(context.Context, work.ID, model.PlanID, time.Time) (bool, error)
}

type User struct {
	ID                   model.SubjectID
	Account              string
	PasswordPHC          string
	TOTPCiphertext       []byte
	LastTOTPStep         uint64
	CredentialGeneration work.Generation
	Disabled             bool
}

type BootstrapToken struct {
	MAC       work.Digest
	ExpiresAt time.Time
}

type LoginChallenge struct {
	ID              model.ChallengeID
	MAC             work.Digest
	UserID          model.SubjectID
	Generation      work.Generation
	TrustGeneration work.Generation
	ExpiresAt       time.Time
	SetupUser       User
}

type Session struct {
	ports.HumanSession
	MAC                  work.Digest
	CredentialGeneration work.Generation
	TrustGeneration      work.Generation
	AuthenticatedAt      time.Time
	RecentMFAAt          time.Time
	LastSeenAt           time.Time
	Revoked              bool
}

type StepUp struct {
	ID             model.ChallengeID
	SessionID      work.ID
	Binding        work.Digest
	ExpiresAt      time.Time
	ProofMAC       work.Digest
	ProofExpiresAt time.Time
	// Revocation marks a challenge bound to a revocation, which a failed
	// upgrade's write hold still lets start (UP-F-11, R6DRO-013).
	Revocation bool
}
