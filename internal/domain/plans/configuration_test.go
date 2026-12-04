package plans

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestConfigurationActionKeepsExternalWorkOutOfTheTenantTransaction(t *testing.T) {
	for _, test := range []struct {
		action model.Action
		local  bool
		edge   bool
	}{
		{"planNotificationSet", true, true},
		{"planProviderAccountConnect", false, true},
		{"planRouteSet", false, true},
		{"planRouteDelete", false, true},
		{"planTunnelConnect", false, true},
		{"planTunnelRotate", false, true},
		{"planTunnelDelete", false, true},
		{"planSpecApply", true, true},
		{"planImportBundle", true, true},
		{"planNotificationTest", false, true},
		{"planAppDeploy", false, false},
	} {
		if local, edge := LocalConfiguration(test.action), EdgeConfiguration(test.action); local != test.local || edge != test.edge {
			t.Errorf("%s classification = local %t, edge %t; want local %t, edge %t", test.action, local, edge, test.local, test.edge)
		}
	}
}

type reviewedRoutePlanRows struct {
	ports.TenantTx
	ports.PlanRows
	plan model.ChangePlan
}

func (r reviewedRoutePlanRows) Plans() ports.PlanRows { return r }

func (r reviewedRoutePlanRows) GetForApply(context.Context, model.PlanID) (model.ChangePlan, error) {
	return r.plan, nil
}

type reviewedRouteRows struct {
	fixtureApproverRows
	metadata Metadata
}

func (r reviewedRouteRows) Metadata(context.Context, model.PlanID) (Metadata, error) {
	return r.metadata, nil
}

func TestReviewedRouteReplayRequiresTheCurrentGrant(t *testing.T) {
	person, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.ScopeRef{InstallationID: work.ID{2}, OrganizationID: work.ID{3}, ProjectID: work.ID{4}, EnvironmentID: work.ID{5}}
	scope, err := model.NewTenantScope(person, work.ScopeEnvironment, ref)
	if err != nil {
		t.Fatal(err)
	}
	const action = "planRouteSet"
	accept := func(context.Context, ports.TenantTx, model.ChangePlan) error { return nil }
	service := Service{registry: ports.PlanRegistryStub{action: accept}}
	request := CreateRequest{Scope: scope, Action: action}
	resource := ports.ScopedResource{Scope: ref, Resource: work.ResourceRef{ID: work.ID{6}}}
	for _, tc := range []struct {
		name   string
		change func(*model.ChangePlan, *reviewedRouteRows)
		want   error
	}{
		{name: "current bound grant"},
		{"foreign subject", func(p *model.ChangePlan, _ *reviewedRouteRows) { p.Subject = model.SubjectID{9} }, errcode.RES001},
		{"changed credential", func(_ *model.ChangePlan, rows *reviewedRouteRows) { rows.boundary.Access.Credential = policy.PAT }, errcode.AUTH002},
		{"changed resource", func(_ *model.ChangePlan, rows *reviewedRouteRows) { rows.boundary.Resource.Resource.ID = work.ID{7} }, errcode.AUTH002},
		{"revoked grant", func(_ *model.ChangePlan, rows *reviewedRouteRows) { rows.boundary.Access.Revoked = true }, errcode.AUTH002},
		{"read failure", func(_ *model.ChangePlan, rows *reviewedRouteRows) { rows.err = errcode.PLATFORM001 }, errcode.PLATFORM001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := model.ChangePlan{ID: model.PlanID{8}, Scope: ref, Subject: person.ID(), Action: action, Risk: model.RiskSensitive}
			rows := reviewedRouteRows{
				fixtureApproverRows: fixtureApproverRows{boundary: Boundary{
					Resource: resource, TrustGeneration: 1, Policy: ports.PolicySnapshot{Generation: 1, Risk: model.RiskSafe},
					Access: policy.Access{Subject: person, Scope: ref, Credential: policy.Human, Permissions: []string{"routes:write"}, Generation: 1, MFA: true},
				}},
				metadata: Metadata{SubjectKind: person.Kind(), Credential: policy.Human, Resource: resource, Input: []byte("{}")},
			}
			if tc.change != nil {
				tc.change(&record, &rows)
			}
			var err error
			record.Digest, err = reviewDigest(record, rows.metadata)
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.replayReviewedPlan(t.Context(), reviewedRoutePlanRows{plan: record}, rows, request, record.ID)
			if !errors.Is(err, tc.want) || (tc.want == nil && got != record) {
				t.Fatalf("reviewed replay = %+v, %v; want plan %s and error %v", got, err, record.ID, tc.want)
			}
		})
	}
}

func TestConfigurationPlanSchedulesOnlyExternalRouteTransitions(t *testing.T) {
	changes := []ChangeUnit{{Transition: "Route/Create"}, {Transition: "Service/Update"}, {Transition: "Route/Delete"}}
	for _, check := range []struct {
		action  model.Action
		tailnet bool
		steps   work.StepNumber
	}{
		{"planSpecApply", false, 2},
		{"planImportBundle", false, 2},
		{"planNotificationSet", false, 0},
		{"planRouteDelete", false, 1},
		{"planSpecApply", true, 1},
	} {
		if got := changePlanSteps(check.action, changes, check.tailnet); got != check.steps {
			t.Fatalf("action %s tailnet=%v: steps=%d want=%d", check.action, check.tailnet, got, check.steps)
		}
	}
}

func TestTailnetIntentBindsThePlanScopeTargetAndOperation(t *testing.T) {
	account := work.ID{7}
	input := []byte(`{"ProviderAccountRef":"` + account.String() + `","Spec":{"Network":{"Provider":"tailscale"}}}`)
	if got := TailnetBinding("planServerAdd", input); got != account {
		t.Fatalf("tailnet provider account=%s want=%s", got, account)
	}
	if got := TailnetBinding("planAppDeploy", input); got != (work.ID{}) {
		t.Fatalf("unrelated plan selected provider account %s", got)
	}
	if got := TailnetBinding("planServerAdd", []byte(`{"Spec":{"Network":{"Provider":"other"}}}`)); got != (work.ID{}) {
		t.Fatalf("non-tailnet server selected provider account %s", got)
	}
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	target := work.ID{3}
	intent := TailnetJoinIntent(scope, target, model.OperationID{4})
	if intent.Action != "issueTailnetJoin" || intent.Resource.Scope != scope || intent.Resource.Resource.ID != target ||
		intent.Digest == (work.Digest{}) || intent.Digest == TailnetJoinIntent(scope, target, model.OperationID{5}).Digest {
		t.Fatalf("tailnet intent is not bound to the authorized scope, target and operation: %+v", intent)
	}
}
