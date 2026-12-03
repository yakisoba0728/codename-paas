package plans

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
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
