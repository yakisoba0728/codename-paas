package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type EnrollmentDecision struct {
	ID, Incident   work.ID
	BaseGeneration int64
	Fingerprint    work.Digest
	// RequestDigest fingerprints the whole request for idempotent replays. Intent is the step-up intent digest
	// (trust.EnrollmentApprovalDigest) that the signer recomputes before it issues a certificate.
	RequestDigest, Intent work.Digest
	IdempotencyKey        string
	Session               HumanSession
	Proof                 StepUpToken
}

type EnrollmentApprover interface {
	ApproveEnrollment(context.Context, TenantScope, StepUpAuthenticator, EnrollmentDecision) (FleetEnrollment, error)
}

type AgentQuarantineDecision struct {
	Agent, Incident work.ID
	RequestDigest   work.Digest
	IdempotencyKey  string
	Session         HumanSession
	Proof           StepUpToken
}

type AgentQuarantineRelease struct {
	Operation             Operation
	CreatedAt, FinishedAt time.Time
}

type AgentQuarantineReleaser interface {
	ReleaseAgentQuarantine(context.Context, TenantScope, StepUpAuthenticator, AgentQuarantineDecision) (AgentQuarantineRelease, error)
}
