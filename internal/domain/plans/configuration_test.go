package plans

import (
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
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
