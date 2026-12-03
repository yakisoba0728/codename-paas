package ports

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
)

type EnrollmentDecision struct {
	ID, Incident   work.ID
	BaseGeneration int64
	Fingerprint    work.Digest
	RequestDigest  work.Digest
	IdempotencyKey string
	Session        HumanSession
	Proof          StepUpToken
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

type AgentQuarantineReleaser interface {
	ReleaseAgentQuarantine(context.Context, TenantScope, StepUpAuthenticator, AgentQuarantineDecision) error
}
