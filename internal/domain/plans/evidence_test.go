package plans_test

import (
	"context"
	"testing"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type evidenceStore struct{}

func (evidenceStore) InTenant(transaction ports.TenantTx) (plans.Rows, error) {
	rows, err := planStore{}.InTenant(transaction)
	return evidenceRows{rows.(planRows)}, err
}

type evidenceRows struct{ planRows }

func (evidenceRows) AllowApprovedIrreversible(action model.Action) bool {
	return action == "planAppDeploy"
}
func (evidenceRows) RequireApplyMFA(model.Action) bool { return true }

func TestActionEvidenceOptInRequiresFreshHumanMFA(t *testing.T) {
	f := newFixture(t)
	keyBytes := work.Digest{1}
	key := secretvalue.New(keyBytes[:])
	defer key.Destroy()
	svc, err := plans.New(ports.RepositoryStub{Tenant: f.repo.inTenant}, evidenceStore{}, ports.PlanRegistryStub{
		action: func(context.Context, ports.TenantTx, model.ChangePlan) error { return nil },
	}, f.repo, f.clock, id.Random{}, mfa{}, func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
		return errcode.APPROVAL002
	}, key)
	requireError(t, err, nil)
	f.service = svc
	automation := scopeFor(t, 1, model.SubjectAutomation)
	_, err = svc.Create(t.Context(), createRequest(automation, 1, "action-proof-123456"))
	requireError(t, err, errcode.AUTH002)
	human := scopeFor(t, 2, model.SubjectHuman)
	p := f.create(t, createRequest(human, 1, "action-proof-123456"))
	req := plans.ApplyRequest{
		Scope: human, RequestID: requestID, PlanID: p.ID, IfMatch: plans.ETag(p.Digest),
		IdempotencyKey: "apply-proof-12345678",
	}
	_, err = svc.Apply(t.Context(), req)
	requireError(t, err, errcode.AUTH003)
	req.Session.Subject = human.Subject().ID()
	_, err = svc.Apply(t.Context(), req)
	requireError(t, err, nil)
	if !f.repo.state.proofUsed {
		t.Fatal("opted-in action did not consume fresh MFA")
	}
}
