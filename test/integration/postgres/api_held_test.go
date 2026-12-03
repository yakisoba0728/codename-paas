//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type heldTestRows struct {
	boundary deploy.StepBoundary
	current  deploy.RatedStep
}

func (r *heldTestRows) LockStep(context.Context, ports.TenantTx, ports.LeaseFence) (deploy.StepBoundary, error) {
	return r.boundary, nil
}

func (r *heldTestRows) ResolveHeld(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, _ deploy.ResolveRequest) (deploy.HeldSnapshot, error) {
	op, err := tx.Operations().Get(ctx, model.OperationID(resource.Resource.ID))
	return deploy.HeldSnapshot{
		Operation: op, EffectEvidence: work.Digest{1}, CurrentReview: work.Digest{2},
		Approved: r.boundary.Approved, Current: r.current,
	}, err
}

func (*heldTestRows) AcceptResolution(context.Context, ports.TenantTx, model.ChangePlan, deploy.HeldSnapshot, deploy.ResolveRequest) error {
	return nil
}

func (f *apiFixture) checkHeldRetry(t *testing.T, admin *pgx.Conn, ctx context.Context, backend *postgres.IdentityStore, auth *identity.Service,
	human model.TenantScope, session ports.HumanSession, clock *testClock, key secretvalue.Value, workerDSN, sessionToken string) {
	t.Helper()
	ref := human.Ref()
	ref.ProjectID, ref.EnvironmentID = newFixtureID(t), newFixtureID(t)
	_, err := admin.Exec(ctx, "INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'held-project')",
		ref.OrganizationID.String(), ref.ProjectID.String())
	require(t, err)
	_, err = admin.Exec(ctx, "INSERT INTO codename.environments (org_id,project_id,id,name) VALUES ($1,$2,$3,'held-env')",
		ref.OrganizationID.String(), ref.ProjectID.String(), ref.EnvironmentID.String())
	require(t, err)
	scope, err := model.NewTenantScope(human.Subject(), work.ScopeEnvironment, ref)
	require(t, err)

	planStore := postgres.NewPlanStore(backend, func(ctx context.Context, tx ports.TenantTx, action model.Action,
		resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
		if action != deploy.ResolveHeldAction {
			return evaluateProjectPlan(ctx, tx, action, resource, input)
		}
		op, err := tx.Operations().Get(ctx, model.OperationID(resource.Resource.ID))
		resource.Resource.Generation = op.Generation
		return postgres.PlanEvaluation{Resource: resource, SubjectName: "held-deployment"}, err
	})
	auditor := audit.New(backend, func(action model.Action) bool {
		_, ok := policy.Lookup(action)
		return ok
	})
	rows := &heldTestRows{}
	store := deploy.Store{Plans: planStore, Held: rows}
	service, err := plans.New(planStore, store, store.Registry(actionRegistry{}), auditor, clock, id.Random{}, auth,
		auth.ConsumeConfirmationInTx, key)
	require(t, err)
	// Seed a deployment using the real API and worker roles. The fixture supplies the live effect.
	seedService, err := plans.New(planStore, planStore, actionRegistry{}, auditor, clock, id.Random{}, auth,
		auth.ConsumeConfirmationInTx, key)
	require(t, err)
	requestID := model.RequestID(newFixtureID(t))
	plan, err := seedService.Create(ctx, plans.CreateRequest{Scope: scope, RequestID: requestID, Target: newFixtureID(t),
		Action: deploy.Action, IdempotencyKey: rand.Text(), Input: map[string]string{"name": "held-deployment"}})
	require(t, err)
	result, err := seedService.Apply(ctx, plans.ApplyRequest{Scope: scope, RequestID: requestID, PlanID: plan.ID,
		IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()})
	require(t, err)
	op := result.Operation
	worker, err := postgres.OpenWorker(ctx, workerDSN, ref.InstallationID, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	step := deploy.Step{Stage: deploy.Shift, EffectDigest: work.Digest{3}}
	rows.boundary = deploy.StepBoundary{
		Operation: op, Approved: deploy.RatedStep{Step: step, Risk: model.RiskChange}, Current: step,
		AcceptedPolicyGeneration: 1, CurrentPolicyGeneration: 1,
	}
	rows.boundary.Current.ChangesPublicExposure = true
	rows.current = deploy.RatedStep{Step: rows.boundary.Current, Risk: model.RiskSensitive}
	stepKey := ports.StepKey{OrganizationID: ref.OrganizationID, OperationID: op.ID, Step: 1,
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	require(t, worker.EnsureStep(ctx, stepKey, step.EffectDigest, work.ID{}, work.ID{}))
	fence, err := worker.Acquire(ctx, stepKey)
	require(t, err)
	workerCtx := ports.WithRequestID(ctx, requestID)
	require(t, worker.InTenantTx(workerCtx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		allowed, err := deploy.CheckStep(ctx, tx, rows, fence)
		if err == nil && allowed {
			t.Error("worker allowed an uncovered effect")
		}
		return err
	}))
	var view server.Operation
	f.call(t, false, "GET", "/api/v1/operations/"+work.ID(op.ID).String(), sessionToken, nil, 200, &view)
	if view.Status == nil || view.Status.Phase != server.OperationPhaseHeld ||
		view.Status.Reason == nil || *view.Status.Reason != server.OperationStatusReasonRiskEscalated || view.Status.Problem == nil ||
		view.Status.Problem.Title != "승인 뒤 위험 상향" ||
		view.Status.Problem.Detail != "승인 등급 change → 현재 등급 sensitive, 공개 노출" {
		t.Fatalf("unexpected held operation response: %+v", view.Status)
	}

	createResolution := func(resolution deploy.Resolution, risk model.Risk) model.ChangePlan {
		t.Helper()
		plan, err := service.Create(ctx, plans.CreateRequest{Scope: scope, RequestID: requestID, Target: work.ID(op.ID),
			Action: deploy.ResolveHeldAction, IdempotencyKey: rand.Text(), Input: deploy.ResolveRequest{
				BaseGeneration: op.Generation, Resolution: resolution, Reason: "reviewed rollout",
			}})
		require(t, err)
		if plan.Risk != risk {
			t.Fatalf("resolution %s risk = %s, want %s", resolution, plan.Risk, risk)
		}
		return plan
	}
	prove := func(plan model.ChangePlan, step int64) ports.StepUpToken {
		t.Helper()
		var metadata plans.Metadata
		require(t, planStore.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			rows, err := planStore.InTenant(tx)
			if err != nil {
				return err
			}
			metadata, err = rows.Metadata(ctx, plan.ID)
			return err
		}))
		intent, err := plans.ApplyIntent(plan, metadata, work.ID{})
		require(t, err)
		clock.now = time.Unix(step*30, 0)
		return f.proveIntent(t, ctx, auth, session, intent, step)
	}
	apply := func(plan model.ChangePlan, proof ports.StepUpToken) (plans.ApplyResult, error) {
		return service.Apply(ctx, plans.ApplyRequest{Scope: scope, RequestID: requestID, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest),
			IdempotencyKey: rand.Text(), Session: session, StepUp: proof})
	}
	before := createResolution(deploy.Retry, model.RiskSensitive)
	sensitiveProof := prove(before, f.step+10)
	defer sensitiveProof.Destroy()
	rows.current.MayLoseData, rows.current.Risk = true, model.RiskDestructive
	createResolution(deploy.Skip, model.RiskSensitive)
	createResolution(deploy.Rollback, model.RiskSensitive)
	after := createResolution(deploy.Retry, model.RiskDestructive)
	_, err = apply(before, sensitiveProof)
	expectCode(t, err, errcode.PLAN003)
	_, err = apply(after, sensitiveProof)
	expectCode(t, err, errcode.AUTH003)
	var accepted int
	const countResolutions = "SELECT count(*) FROM codename.operations WHERE org_id=$1 AND action=$2"
	require(t, admin.QueryRow(ctx, countResolutions, ref.OrganizationID.String(), deploy.ResolveHeldAction).Scan(&accepted))
	if accepted != 0 {
		t.Fatalf("low-grade proof accepted %d resolutions", accepted)
	}
	destructiveProof := prove(after, f.step+11)
	defer destructiveProof.Destroy()
	applied, err := apply(after, destructiveProof)
	require(t, err)
	if applied.Operation.PlanID != after.ID || applied.Operation.Status.Phase != model.OperationQueued {
		t.Fatalf("destructive proof did not queue its reviewed resolution: %+v", applied)
	}
}
