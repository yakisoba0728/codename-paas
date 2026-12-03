package policy

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func actor(t *testing.T, kind model.SubjectKind) ports.Principal {
	t.Helper()
	principal, err := model.NewSubject(model.SubjectID{3}, kind)
	if err != nil {
		t.Fatal(err)
	}
	return principal
}

func TestAIGrantIntersectionAndApprovals(t *testing.T) {
	ai := actor(t, model.SubjectAutomation)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	a := Access{
		Subject: ai, Scope: scope, Credential: AI, Generation: 1,
		Permissions: []string{"routes:read", "routes:write", "releases:write", "human-fresh-mfa", "secrets:write-value"},
		Tools:       []string{"read", "deploy", "routes", "config"}, MaxRisk: model.RiskDestructive,
	}
	cases := []struct {
		action       model.Action
		risk         model.Risk
		irreversible bool
		adjust       func(*Access)
		want         Requirement
		denial       error
	}{
		{action: "getRoute", risk: model.RiskRead, adjust: func(a *Access) { a.Tools = []string{"read"} }},
		{action: "planAppDeploy", risk: model.RiskChange, want: Approval},
		{action: "planAppDeploy", risk: model.RiskChange, adjust: func(a *Access) { a.AllowUnprotectedChange = true }},
		{action: "planRouteDelete", risk: model.RiskDestructive, want: ApprovalOrConfirmation},
		{action: "planRouteDelete", risk: model.RiskDestructive, irreversible: true, want: Approval},
		{action: "planRouteDelete", risk: model.RiskSafe, denial: errcode.AUTH002},
		{action: "planAppDeploy", risk: model.RiskChange, adjust: func(a *Access) { a.Scope.ProjectID[0]++ }, denial: errcode.AUTH002},
		{action: "planAppDeploy", risk: model.RiskChange, adjust: func(a *Access) { a.AIWriteDisabled = true }, denial: errcode.AI001},
		{action: "planAppDeploy", risk: model.RiskChange, adjust: func(a *Access) { a.Tools = []string{"read"} }, denial: errcode.AI002},
		{action: "planAppDeploy", risk: model.RiskChange, adjust: func(a *Access) { a.MaxRisk = model.RiskRead }, denial: errcode.AI002},
		{action: "planSecretSet", risk: model.RiskSensitive, adjust: func(a *Access) { a.Permissions = []string{"secrets:write-reference"} }, denial: errcode.AUTH002},
		{action: "planEnvironmentAIPolicy", risk: model.RiskSensitive, denial: errcode.AUTH002},
		{action: "bootstrapBegin", risk: model.RiskSensitive, denial: errcode.AUTH002},
		{action: "getChangePlan", risk: model.RiskRead, denial: errcode.AUTH002},
		{action: "unknown", risk: model.RiskRead, denial: errcode.AUTH002},
	}
	for _, tc := range cases {
		access := a
		if tc.adjust != nil {
			tc.adjust(&access)
		}
		got, err := Evaluate(access, ai, tc.action, ports.ScopedResource{Scope: scope}, ports.PolicySnapshot{Generation: 1, Risk: tc.risk}, tc.irreversible)
		if got != tc.want || !errors.Is(err, tc.denial) {
			t.Errorf("%s at %s = %v, %v; want %v, %v", tc.action, tc.risk, got, err, tc.want, tc.denial)
		}
	}
}

func TestHumanPlansRequireApplyMFAInsteadOfApproval(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	resource := ports.ScopedResource{Scope: scope}
	for _, action := range []model.Action{ports.PlanSecretSet, "planBackupDestination", "planBackupPolicySet", "planBackupCreate", "planBackupVerify"} {
		rule, _ := Lookup(action)
		snapshot := ports.PolicySnapshot{Generation: 1, Risk: rule.Risk}
		for _, subject := range []struct {
			kind       model.SubjectKind
			credential Credential
			want       Requirement
		}{{model.SubjectHuman, Human, FreshMFA}, {model.SubjectAutomation, AI, Approval}} {
			principal := actor(t, subject.kind)
			access := Access{Scope: scope, Subject: principal, Credential: subject.credential, MFA: true,
				Permissions: []string{rule.Permission}, Tools: rule.Toolsets, MaxRisk: model.RiskDestructive, Generation: 1}
			got, err := Evaluate(access, principal, action, resource, snapshot, false)
			if err != nil || got != subject.want {
				t.Errorf("%s credential %v: requirement %v, error %v, want %v", action, subject.credential, got, err, subject.want)
			}
		}
	}
}

func TestHumanFreshMFA(t *testing.T) {
	for _, tc := range []struct {
		action       model.Action
		irreversible bool
		want         bool
	}{
		{"planEnvironmentCreate", false, false}, {"planEnvironmentCreate", true, true},
		{"planSecretSet", false, true}, {"issueTailnetJoin", false, true}, {"planEnvironmentAIPolicy", false, true},
		{"planResolveHeldOperation", false, false}, {"planResolveHeldOperation", true, false},
		{model.PlanAgentRevoke, true, true}, {"unknown", true, false},
	} {
		if got := HumanFreshMFA(tc.action, tc.irreversible); got != tc.want {
			t.Errorf("HumanFreshMFA(%s, %t) = %t, want %t", tc.action, tc.irreversible, got, tc.want)
		}
	}
}

// TestHumanFreshMFAMatchesEvaluate keeps the requirement a plan shows its human author equal to the one its apply
// enforces, for every action a person may plan.
func TestHumanFreshMFAMatchesEvaluate(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	principal := actor(t, model.SubjectHuman)
	for action, rule := range catalog {
		for _, irreversible := range []bool{false, true} {
			risk := rule.Risk
			if irreversible {
				risk = model.RiskDestructive
			}
			access := Access{Scope: scope, Subject: principal, Credential: Human, MFA: true, Permissions: []string{rule.Permission}, Generation: 1}
			got, err := Evaluate(access, principal, action, ports.ScopedResource{Scope: scope}, ports.PolicySnapshot{Generation: 1, Risk: risk}, irreversible)
			if err != nil {
				continue
			}
			if enforced := got == FreshMFA || got == ApprovalWithFreshMFA; enforced != HumanFreshMFA(action, irreversible) {
				t.Errorf("%s irreversible=%t: apply requires %v, HumanFreshMFA reports %t", action, irreversible, got, !enforced)
			}
		}
	}
}

type source struct {
	access Access
	err    error
}

func (s source) Access(context.Context, ports.Principal, ports.ScopedResource) (Access, error) {
	return s.access, s.err
}

func TestCurrentAuthorityAndExecutionRecheck(t *testing.T) {
	human := actor(t, model.SubjectHuman)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	resource := ports.ScopedResource{Scope: scope}
	a := Access{Subject: human, Scope: scope, Credential: Human, Generation: 7, MFA: true, Permissions: []string{"human-fresh-mfa", "operations:read"}}
	snapshot := ports.PolicySnapshot{Generation: 7, Risk: model.RiskSensitive}
	authorizer := New(source{access: a})
	decision, err := authorizer.Decide(t.Context(), human, "createToken", resource, snapshot)
	if err != nil || decision.Allowed || decision.Code != string(errcode.AUTH003) {
		t.Fatalf("fresh MFA gate: %v, %v", decision, err)
	}
	snapshot.Risk = model.RiskRead
	decision, err = authorizer.Decide(t.Context(), human, "getOperation", resource, snapshot)
	if err != nil || !decision.Allowed {
		t.Fatalf("permitted read denied: %v, %v", decision, err)
	}
	accepted := model.OperationAuthorization{Subject: human, Action: "getOperation", Scope: scope, PolicyGeneration: 7, PlanDigest: work.Digest{9}}
	boundary := ports.ExecutionBoundary{Resource: resource, Policy: snapshot}
	for _, revoked := range []bool{false, true} {
		a.Revoked = revoked
		decision, err = New(source{access: a}).RecheckExecution(t.Context(), accepted, boundary)
		if err != nil || decision.Allowed == revoked {
			t.Fatalf("revoked %v: %v, %v", revoked, decision, err)
		}
	}
	boundary.Policy.Generation++
	decision, err = authorizer.RecheckExecution(t.Context(), accepted, boundary)
	if err != nil || decision.Code != string(errcode.PLAN003) {
		t.Fatalf("generation fencing: %v, %v", decision, err)
	}
}

func TestScopedCIAndDelegation(t *testing.T) {
	ci := actor(t, model.SubjectAutomation)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	resource := ports.ScopedResource{Scope: scope, Resource: work.ResourceRef{ID: work.ID{8}}}
	grant := Access{Subject: ci, Scope: scope, Credential: CI, Target: resource.Resource.ID, Generation: 1, Permissions: []string{"artifacts:write", "operations:read", "releases:write"}}
	snapshot := ports.PolicySnapshot{Generation: 1, Risk: model.RiskChange}
	_, err := Evaluate(grant, ci, "planArtifactSubmit", resource, snapshot, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Evaluate(grant, ci, "planAppDeploy", resource, snapshot, false)
	if !errors.Is(err, errcode.AUTH002) {
		t.Fatalf("CI authorization for general deployment: %v", err)
	}
	snapshot.Risk = model.RiskRead
	resource.Resource.ID[0]++
	_, err = Evaluate(grant, ci, "getOperation", resource, snapshot, false)
	if !errors.Is(err, errcode.AUTH002) {
		t.Fatalf("CI exceeded application grant: %v", err)
	}
	if !DelegablePermission("artifacts:write") || DelegablePermission("human-fresh-mfa") || DelegablePermission("plan-original:apply") {
		t.Fatal("delegation includes internal authority")
	}
}
