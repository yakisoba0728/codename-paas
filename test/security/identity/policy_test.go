package identity_test

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestE2E25AutomationCannotAuthorizeHumanEvidence(t *testing.T) {
	principal, err := model.NewSubject(model.SubjectID{1}, model.SubjectAutomation)
	if err != nil {
		t.Fatal(err)
	}
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	access := policy.Access{
		Subject: principal, Scope: scope, Credential: policy.AI,
		Permissions: []string{"human-fresh-mfa", "human-mfa"},
		Tools:       []string{"config", "deploy"}, Generation: 1, MaxRisk: model.RiskDestructive, MFA: true,
	}
	for _, action := range []model.Action{"approveApproval", "denyApproval", "createToken", "enableAI", "revokeToken", "planEnvironmentAIPolicy"} {
		_, err := policy.Evaluate(access, principal, action,
			ports.ScopedResource{Scope: scope}, ports.PolicySnapshot{Generation: 1, Risk: model.RiskSensitive}, false)
		if !errors.Is(err, errcode.AUTH002) {
			t.Errorf("automation escaped the human-only boundary for %s: %v", action, err)
		}
	}
}
