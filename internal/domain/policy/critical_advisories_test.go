package policy

import (
	"errors"
	"regexp"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var errAccessRead = errors.New("access source must not be read")

func TestCriticalAdvisoryStaleAuthority(t *testing.T) {
	human := actor(t, model.SubjectHuman)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	access := Access{Subject: human, Scope: scope, Credential: Human, Generation: 7, Permissions: []string{"releases:write"}}
	accepted := model.OperationAuthorization{Subject: human, Action: "planAppDeploy", Scope: scope, PolicyGeneration: 7, PlanDigest: work.Digest{9}}
	current := ports.ExecutionBoundary{
		Resource: ports.ScopedResource{Scope: scope, Resource: work.ResourceRef{ID: work.ID{5}}},
		Policy:   ports.PolicySnapshot{Generation: 7, Risk: model.RiskChange},
	}
	for _, tc := range []struct {
		id    string
		stale func(*model.OperationAuthorization, *ports.ExecutionBoundary)
	}{
		{"GHSA-jj6h-388v-9rwm", func(_ *model.OperationAuthorization, b *ports.ExecutionBoundary) {
			b.Resource.Scope.EnvironmentID = work.ID{8}
		}},
		{"GHSA-87rx-r765-9c93", func(_ *model.OperationAuthorization, b *ports.ExecutionBoundary) { b.Policy.Generation++ }},
		{"GHSA-9f4v-6m79-92m8", func(a *model.OperationAuthorization, _ *ports.ExecutionBoundary) { a.PlanDigest = work.Digest{} }},
		{"GHSA-2jv8-39rp-cqqr", func(a *model.OperationAuthorization, _ *ports.ExecutionBoundary) { a.Scope.OrganizationID = work.ID{6} }},
	} {
		t.Run("CT-GEN-01/"+tc.id, func(t *testing.T) {
			decision, err := New(source{access: access}).RecheckExecution(t.Context(), accepted, current)
			if err != nil || !decision.Allowed {
				t.Fatalf("current authorization denied: %v, %v", decision, err)
			}
			staleAuthorization, staleBoundary := accepted, current
			tc.stale(&staleAuthorization, &staleBoundary)
			decision, err = New(source{err: errAccessRead}).RecheckExecution(t.Context(), staleAuthorization, staleBoundary)
			if err != nil || decision.Allowed || decision.Code != string(errcode.PLAN003) {
				t.Fatalf("stale authorization: %v, %v", decision, err)
			}
			t.Logf("stale authorization denied with %s before current access was read", decision.Code)
		})
	}
}

func TestCriticalAdvisoryUnsupportedActions(t *testing.T) {
	human := actor(t, model.SubjectHuman)
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	access := Access{Subject: human, Scope: scope, Credential: Human, Generation: 7, Permissions: []string{"operations:read"}}
	resource := ports.ScopedResource{Scope: scope}
	snapshot := ports.PolicySnapshot{Generation: 7, Risk: model.RiskRead}
	for _, tc := range []struct {
		id      string
		feature *regexp.Regexp
		actions []model.Action
	}{
		{"GHSA-5cvm-v3wv-2gw3", regexp.MustCompile(`(?i)command|shell|script`), []model.Action{"runCommand", "planCommandRun"}},
		{"GHSA-9889-w3j8-rm22", regexp.MustCompile(`(?i)credential`), []model.Action{"getCredential", "listCredentials"}},
		{"GHSA-pwg8-2x8c-wc2m", regexp.MustCompile(`(?i)container|attach|exec`), []model.Action{"attachContainer", "execContainer", "streamContainerLogs"}},
		{"GHSA-9f4v-6m79-92m8", regexp.MustCompile(`(?i)remote|relay`), []model.Action{"relayRemoteCommand", "planRemoteExec"}},
	} {
		t.Run("CT-UNSUP-01/"+tc.id, func(t *testing.T) {
			decision, err := New(source{access: access}).Decide(t.Context(), human, "getOperation", resource, snapshot)
			if err != nil || !decision.Allowed {
				t.Fatalf("catalog action denied: %v, %v", decision, err)
			}
			for action := range catalog {
				if tc.feature.MatchString(string(action)) {
					t.Fatalf("catalog exposes %s", action)
				}
			}
			for _, action := range tc.actions {
				decision, err := New(source{err: errAccessRead}).Decide(t.Context(), human, action, resource, snapshot)
				if _, known := Lookup(action); known || err != nil || decision.Allowed || decision.Code != string(errcode.AUTH002) {
					t.Fatalf("unsupported %s: %v, %v", action, decision, err)
				}
			}
			t.Logf("%d unsupported actions denied with %s before access was read", len(tc.actions), errcode.AUTH002)
		})
	}
}
