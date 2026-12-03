package ports

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
)

type EnrollmentDecision struct {
	ID             work.ID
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
