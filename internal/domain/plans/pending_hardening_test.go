package plans

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type pendingFixtureClock struct{ time.Time }

func (c pendingFixtureClock) Now() time.Time { return c.Time }

func TestPendingApprovalRequiresEveryBindingAndExpiry(t *testing.T) {
	now := time.Unix(100, 0)
	s := Service{clock: pendingFixtureClock{now}}
	for _, tc := range []struct {
		name   string
		change func(*model.ChangePlan, *Approval)
		want   error
	}{
		{"valid pending approval", nil, nil},
		{"terminal plan", func(p *model.ChangePlan, _ *Approval) { p.Phase = model.PlanDenied }, errcode.APPROVAL001},
		{"foreign plan", func(_ *model.ChangePlan, a *Approval) { a.PlanID[0]++ }, errcode.APPROVAL001},
		{"different approval", func(_ *model.ChangePlan, a *Approval) { a.ID[0]++ }, errcode.APPROVAL001},
		{"different bound approval digest", func(_ *model.ChangePlan, a *Approval) { a.Digest[0]++ }, errcode.APPROVAL001},
		{"different current plan digest", func(p *model.ChangePlan, _ *Approval) { p.Digest[0]++ }, errcode.APPROVAL001},
		{"already decided", func(_ *model.ChangePlan, a *Approval) { a.Decider = model.SubjectID{4} }, errcode.APPROVAL001},
		{"sensitive plan in batch", func(p *model.ChangePlan, _ *Approval) { p.Risk = model.RiskSensitive }, errcode.APPROVAL001},
		{"irreversible plan in batch", func(p *model.ChangePlan, _ *Approval) { p.Irreversible = true }, errcode.APPROVAL001},
		{"plan expires at decision", func(p *model.ChangePlan, _ *Approval) { p.ExpiresAt = now }, errcode.PLAN002},
		{"approval expires at decision", func(_ *model.ChangePlan, a *Approval) { a.ExpiresAt = now }, errcode.PLAN002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := ApprovalItem{ID: work.ID{1}, PlanID: model.PlanID{2}, Digest: work.Digest{3}}
			plan := model.ChangePlan{ID: item.PlanID, Digest: item.Digest, Phase: model.PlanAwaitingApproval, Risk: model.RiskChange, ExpiresAt: now.Add(time.Second)}
			approval := Approval{ID: item.ID, PlanID: item.PlanID, Digest: item.Digest, ExpiresAt: now.Add(time.Second)}
			if tc.change != nil {
				tc.change(&plan, &approval)
			}
			if err := s.checkPending(plan, approval, item, true); !errors.Is(err, tc.want) {
				t.Fatalf("pending approval error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSingleItemBatchRetainsBatchAuthorization(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	item := ApprovalItem{ID: work.ID{3}, PlanID: model.PlanID{4}, Digest: work.Digest{5}}
	batch, err := ApprovalBatchIntent(scope, []ApprovalItem{item})
	if err != nil || batch.Action != "approveApprovalBatch" || batch.Resource.Resource.ID != (work.ID{}) {
		t.Fatalf("single-item batch intent = %+v, %v", batch, err)
	}
	single, err := ApprovalIntent(scope, []ApprovalItem{item}, true)
	if err != nil || single.Action != "denyApproval" || single.Resource.Resource.ID != item.ID {
		t.Fatalf("single denial intent = %+v, %v", single, err)
	}
	if _, err := approvalIntent(scope, []ApprovalItem{item}, true, true); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("batch denial intent = %v, want %v", err, errcode.REQ006)
	}
}

type fixtureApproverRows struct {
	Rows
	boundary Boundary
	err      error
}

func (r fixtureApproverRows) Boundary(context.Context, ports.Principal, model.Action, ports.ScopedResource, json.RawMessage) (Boundary, error) {
	return r.boundary, r.err
}

func TestApproverRequiresPolicyAndExactResolvedResource(t *testing.T) {
	person, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope := model.ScopeRef{InstallationID: work.ID{2}, OrganizationID: work.ID{3}}
	item := ApprovalItem{ID: work.ID{4}, PlanID: model.PlanID{5}, Digest: work.Digest{6}}
	intent, err := ApprovalIntent(scope, []ApprovalItem{item}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*fixtureApproverRows)
		want   error
	}{
		{"exact resource with MFA", nil, nil},
		{"lookup failure", func(r *fixtureApproverRows) { r.err = errcode.PLATFORM001 }, errcode.PLATFORM001},
		{"policy requires MFA", func(r *fixtureApproverRows) { r.boundary.Access.MFA = false }, errcode.AUTH003},
		{"resolved approval differs", func(r *fixtureApproverRows) { r.boundary.Resource.Resource.ID[0]++ }, errcode.AUTH002},
		{"resolved organization differs", func(r *fixtureApproverRows) {
			r.boundary.Resource.Scope.OrganizationID[0]++
			r.boundary.Access.Scope = r.boundary.Resource.Scope
		}, errcode.AUTH002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := fixtureApproverRows{boundary: Boundary{
				Resource: intent.Resource,
				Access: policy.Access{Subject: person, Scope: scope, Credential: policy.Human,
					Permissions: []string{"human-fresh-mfa"}, Generation: 1, MFA: true},
				Policy: ports.PolicySnapshot{Generation: 1, Risk: model.RiskSensitive},
			}}
			if tc.change != nil {
				tc.change(&rows)
			}
			if err := (&Service{}).checkApprover(t.Context(), rows, person, intent); !errors.Is(err, tc.want) {
				t.Fatalf("approval authorization error = %v, want %v", err, tc.want)
			}
		})
	}
}
