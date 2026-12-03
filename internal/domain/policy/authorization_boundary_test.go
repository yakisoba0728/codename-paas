package policy

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestCredentialKindMustMatchSubject(t *testing.T) {
	human := actor(t, model.SubjectHuman)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	grant := Access{Credential: PAT, Subject: human, Scope: scope, Generation: 1, Permissions: []string{"operations:read"}}
	_, err := Evaluate(grant, human, "getOperation", ports.ScopedResource{Scope: scope},
		ports.PolicySnapshot{Generation: 1, Risk: model.RiskRead}, false)
	if !errors.Is(err, errcode.AUTH002) {
		t.Fatalf("credential and subject kind mismatch returned %v", err)
	}
}

func TestHumanMFAPermissionsRequireMFA(t *testing.T) {
	human := actor(t, model.SubjectHuman)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	grant := Access{Credential: Human, Subject: human, Scope: scope, Generation: 1, Permissions: []string{"human-mfa"}}
	resource := ports.ScopedResource{Scope: scope}
	snapshot := ports.PolicySnapshot{Generation: 1, Risk: model.RiskRead}
	if _, err := Evaluate(grant, human, "listApproval", resource, snapshot, false); !errors.Is(err, errcode.AUTH003) {
		t.Fatalf("session without MFA returned %v", err)
	}
	grant.MFA = true
	if _, err := Evaluate(grant, human, "listApproval", resource, snapshot, false); err != nil {
		t.Fatal(err)
	}
}

func TestPurposeTokensRejectElevatedRisk(t *testing.T) {
	subject := actor(t, model.SubjectAutomation)
	resource := ports.ScopedResource{
		Scope: model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}, Resource: work.ResourceRef{ID: work.ID{3}},
	}
	for _, tc := range []struct {
		name       string
		credential Credential
		action     model.Action
		permission string
	}{
		{"PAT", PAT, "planProjectCreate", "projects:write"},
		{"CI", CI, "planArtifactSubmit", "artifacts:write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := Access{Subject: subject, Credential: tc.credential, Scope: resource.Scope, Target: resource.Resource.ID,
				Generation: 1, Permissions: []string{tc.permission}}
			if _, err := Evaluate(grant, subject, tc.action, resource, ports.PolicySnapshot{Generation: 1, Risk: model.RiskChange}, false); err != nil {
				t.Fatal(err)
			}
			for _, risk := range []model.Risk{model.RiskSensitive, model.RiskDestructive} {
				_, err := Evaluate(grant, subject, tc.action, resource, ports.PolicySnapshot{Generation: 1, Risk: risk}, false)
				if !errors.Is(err, errcode.AUTH002) {
					t.Fatalf("%s at %s returned %v", tc.name, risk, err)
				}
			}
		})
	}
}
