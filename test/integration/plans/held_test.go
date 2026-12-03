package plans_test

import (
	"context"
	"testing"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestIR4C01EscalationHoldsUntilFreshHumanMFA(t *testing.T) {
	f := newFixture(t)
	op := f.acceptDeployment(t)
	f.assertStep(t, op, true)
	f.repo.state.liveStep.MayLoseData = true
	f.assertStep(t, op, false)
	held := f.repo.state.operations[op.ID]
	if held.Status != (model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonPolicyChanged}) {
		t.Fatalf("escalated deployment state = %+v", held)
	}
	f.assertStep(t, op, false)
	request := resolutionRequest(f.ai, held)
	_, err := f.service.Create(t.Context(), request)
	requireError(t, err, errcode.AUTH002)

	request.Scope = f.human
	first := f.create(t, request)
	apply := applyRequest(f.human, first, 2)
	apply.Session = ports.HumanSession{Subject: f.human.Subject().ID()}
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.AUTH003)
	f.assertStep(t, op, false)

	oldIntent, err := plans.ApplyIntent(first, f.repo.state.meta[first.ID], work.ID{})
	requireError(t, err, nil)
	f.repo.state.proofs[oldIntent] = true
	f.repo.state.heldEvidence[0]++
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.PLAN003)

	request.IdempotencyKey = "resolve-held-revised"
	current := f.create(t, request)
	apply = applyRequest(f.human, current, 3)
	apply.Session = ports.HumanSession{Subject: f.human.Subject().ID()}
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.AUTH003)
	intent, err := plans.ApplyIntent(current, f.repo.state.meta[current.ID], work.ID{})
	requireError(t, err, nil)
	f.repo.state.proofs[intent] = true
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, nil)
	if f.repo.state.proofs[intent] || !f.repo.state.proofs[oldIntent] || len(f.repo.state.outbox) != 2 {
		t.Fatal("resolution did not consume exactly the bound proof")
	}
	f.assertStep(t, op, true)
	f.repo.state.liveStep.Irreversible = true
	f.assertStep(t, op, false)
}

func TestIR4C01HoldWhenEffectChangesAtSameRisk(t *testing.T) {
	f := newFixture(t)
	op := f.acceptDeployment(t)
	f.repo.state.liveStep.EffectDigest[0]++
	f.assertStep(t, op, false)
	if f.repo.state.operations[op.ID].Status.Phase != model.OperationHeld {
		t.Fatal("step with unreviewed arguments did not hold")
	}
}

func TestIR4C01HistoryLockCannotUseDeploymentResolution(t *testing.T) {
	f := newFixture(t)
	op := f.acceptDeployment(t)
	op.Status = model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonCPHistoryRegressed}
	f.repo.state.operations[op.ID] = op
	_, err := f.service.Create(t.Context(), resolutionRequest(f.human, op))
	requireError(t, err, errcode.PLAN003)
}

func (f fixture) acceptDeployment(t *testing.T) model.Operation {
	t.Helper()
	p := f.create(t, createRequest(f.ai, target, 1, 1))
	accepted, err := f.service.Apply(t.Context(), applyRequest(f.ai, p, 1))
	requireError(t, err, nil)
	return accepted.Operation
}

func (f fixture) assertStep(t *testing.T, op model.Operation, want bool) {
	t.Helper()
	fence := ports.LeaseFence{
		Key: ports.StepKey{OrganizationID: scopeRef.OrganizationID, OperationID: op.ID, Step: 1}, Token: 1,
	}
	var actual bool
	err := f.repo.tenant(t.Context(), f.ai, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		actual, err = deploy.CheckStep(ctx, tx, deploymentRows{}, fence)
		return err
	})
	requireError(t, err, nil)
	if actual != want {
		t.Fatalf("allowed effect = %t, want %t", actual, want)
	}
}

func resolutionRequest(scope model.TenantScope, op model.Operation) plans.CreateRequest {
	return plans.CreateRequest{
		Scope: scope, RequestID: fixtureRequest, Action: deploy.ResolveHeldAction, Target: work.ID(op.ID),
		Input:          deploy.ResolveRequest{BaseGeneration: op.Generation, Resolution: deploy.Retry, Reason: "reviewed migration"},
		IdempotencyKey: "resolve-held-deploy",
	}
}
