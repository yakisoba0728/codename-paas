package identity

import (
	"context"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type EnrollmentScope struct {
	Target work.ID
	Kind   string
	Roles  []string
}

type EnrollmentMinter func() (secretvalue.Value, work.Digest, error)

func (s *Service) IssueEnrollmentRequestInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession,
	target EnrollmentScope, ttl time.Duration, digest work.Digest, proof ports.StepUpToken, mint EnrollmentMinter) (IssuedToken, error) {
	if mint == nil {
		return IssuedToken{}, errcode.PLATFORM002
	}
	scope := tx.Session().Scope().Ref()
	if !validEnrollmentScope(target) || tx.Session().Scope().Kind() != work.ScopeOrganization {
		return IssuedToken{}, errcode.REQ006
	}
	spec, err := withTTL(TokenSpec{Kind: TokenEnrollment, Scope: scope, Enrollment: target, TTL: ttl}, 10*time.Minute, 10*time.Minute)
	if err != nil {
		return IssuedToken{}, err
	}
	rows, grant, user, trust, err := s.tokenIssuer(ctx, tx, session, scope)
	if err != nil {
		return IssuedToken{}, err
	}
	intent := ports.ActionIntent{Action: "createToken", Resource: ports.ScopedResource{Scope: scope}, Digest: digest}
	if _, err := s.ConsumeInTx(ctx, tx, session, intent, proof); err != nil {
		return IssuedToken{}, err
	}
	return s.persistToken(ctx, tx, rows, user, grant, trust, spec, mint)
}

func validEnrollmentScope(target EnrollmentScope) bool {
	if target.Target == (work.ID{}) || len(target.Roles) == 0 || len(sortedUnique(target.Roles)) != len(target.Roles) {
		return false
	}
	switch target.Kind {
	case "Server":
		return subset(target.Roles, []string{"workload", "edge", "builder"})
	case "Cluster":
		return slices.Equal(target.Roles, []string{"cluster-connector"})
	default:
		return false
	}
}
