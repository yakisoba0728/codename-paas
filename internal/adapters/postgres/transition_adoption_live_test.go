package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type adoptionRegistry struct{ TransitionAdoptions }

func (r adoptionRegistry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	return r.Apply, action == model.PlanTransitionAdoption
}

func (adoptionRegistry) CompletesInTransaction(ports.TenantTx, model.Action) bool { return true }

func (r adoptionRegistry) ConfirmTransitionApply(ctx context.Context, request ports.TransitionAdoptionConfirmation) error {
	return r.Confirm(ctx, request)
}

func TestTransitionAdoptionConsumesMFAOnce(t *testing.T) {
	ctx, api := openFixture(t, API)
	_, signer := openFixture(t, Signer)
	ids := id.Random{}
	ref := scopeA.Ref()
	ref.ProjectID, ref.EnvironmentID = workID(projectA), workID("00000000-0000-4000-8000-0000000000a3")
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeEnvironment, ref)
	requireOK(t, err)
	session := seedPlanSession(t, ctx, api, scope)
	key := secretvalue.New([]byte("0123456789abcdef0123456789abcdef"))
	defer key.Destroy()
	backend, err := NewIdentityStore(api, ref.InstallationID, key)
	requireOK(t, err)
	ctx = backend.WithSession(ctx, session)
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, admin.Close(context.WithoutCancel(ctx))) })
	parent, err := ids.New()
	requireOK(t, err)
	seedHeldAdoption(t, ctx, admin, scope, session, parent)
	evidence := fixtureTransitionEvidence(ref, parent)
	body, err := json.Marshal(evidence)
	requireOK(t, err)
	diff := sha256.Sum256(body)
	registry := adoptionRegistry{TransitionAdoptions{
		Review: func(_ context.Context, req ports.TransitionAdoptionRequest) (ports.TransitionAdoptionEvidence, error) {
			if req != evidence.TransitionAdoptionRequest {
				return ports.TransitionAdoptionEvidence{}, errcode.RUN002
			}
			return evidence, nil
		},
		Confirm: func(ctx context.Context, req ports.TransitionAdoptionConfirmation) error {
			return signer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `
SELECT set_config('app.org_id',$1,true);
`, ref.OrganizationID.String())
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `INSERT INTO transition_adoption_verifications(org_id,plan_id,plan_digest,evidence_digest,expires_at)
VALUES ($1,$2,$3,$4,now()+interval '1 minute') ON CONFLICT DO NOTHING`,
					postgresID(ref.OrganizationID), postgresID(work.ID(req.PlanID)), req.Digest[:], diff[:])
				return err
			})
		},
	}}
	stepUp := new(stepUpFixture)
	rows := NewPlanStore(backend, func(ctx context.Context, tx ports.TenantTx, _ model.Action, resource ports.ScopedResource, input json.RawMessage) (PlanEvaluation, error) {
		return registry.Evaluate(ctx, tx, resource, input)
	})
	service, err := plans.New(backend, rows, registry, backend, clock.Real{}, ids, stepUp,
		func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
			return errcode.APPROVAL001
		}, key)
	requireOK(t, err)
	create := plans.CreateRequest{Scope: scope, RequestID: model.RequestID{1}, Action: model.PlanTransitionAdoption,
		IdempotencyKey: "review-held-transition", Target: parent, Input: transitionAdoptionInput{
			BaseGeneration: 1, Resource: evidence.Resource, Target: evidence.Target, Reason: "confirm restored service",
		}}
	plan, err := service.Create(ctx, create)
	requirePlanSQL(t, err)
	create.IdempotencyKey = "separate-review-held-transition"
	other, err := service.Create(ctx, create)
	requirePlanSQL(t, err)
	apply := plans.ApplyRequest{Scope: scope, RequestID: model.RequestID{2}, PlanID: plan.ID,
		IfMatch: plans.ETag(plan.Digest), IdempotencyKey: "adopt-with-operator-proof", Session: session}
	if _, err := service.Apply(ctx, apply); err == nil {
		t.Fatal("the adoption accepted an apply without MFA")
	}
	intent, err := plans.ApplyIntent(plan, plans.Metadata{Resource: ports.ScopedResource{Scope: ref,
		Resource: work.ResourceRef{ID: parent}}}, work.ID{})
	requireOK(t, err)
	proof := seedStepUp(t, ctx, api, scope, session, intent, stepUp)
	defer proof.Destroy()
	apply.StepUp = proof
	wrongPlan := apply
	wrongPlan.PlanID, wrongPlan.IfMatch, wrongPlan.IdempotencyKey = other.ID, plans.ETag(other.Digest), "apply-different-transition-plan"
	if _, err := service.Apply(ctx, wrongPlan); !errors.Is(err, errcode.AUTH003) {
		t.Fatalf("an action token applied a different plan: %v", err)
	}
	result, err := service.Apply(ctx, apply)
	requirePlanSQL(t, err)
	same, err := service.Apply(ctx, apply)
	requirePlanSQL(t, err)
	if !same.Replayed || same.Operation.ID != result.Operation.ID || result.Operation.Status.Phase != model.OperationSucceeded {
		t.Fatalf("unexpected adoption replay: %+v", same)
	}
	apply.IdempotencyKey = "reapply-adopt-with-operator-proof"
	if _, err := service.Apply(ctx, apply); !errors.Is(err, errcode.PLAN005) {
		t.Fatalf("a second adoption apply did not return PLAN005: %v", err)
	}
	checkAdoptionRows(t, ctx, admin, parent, stepUp.id)
}

func fixtureTransitionEvidence(ref model.ScopeRef, parent work.ID) ports.TransitionAdoptionEvidence {
	return ports.TransitionAdoptionEvidence{
		TransitionAdoptionRequest: ports.TransitionAdoptionRequest{Scope: ref, Operation: parent,
			Resource: work.ID{22}, Target: workID("00000000-0000-4000-8000-0000000000a5")},
		PreviousAgent: work.ID{22}, Agent: work.ID{23}, Session: work.ID{24}, Revision: work.ID{25},
		Application: workID("00000000-0000-4000-8000-0000000000a8"), Placement: work.ID{26},
		Generation: 1, Fence: 2, Trust: 1, Enrollment: 2, Sequence: 3, ObservedAt: time.Now().UTC(),
		PreviousWork: work.Digest{1}, Report: work.Digest{2},
	}
}

func seedHeldAdoption(t *testing.T, ctx context.Context, admin *pgx.Conn, scope ports.TenantScope, session ports.HumanSession, parent work.ID) {
	t.Helper()
	ref := scope.Ref()
	plan, err := (id.Random{}).New()
	requireOK(t, err)
	actor, app := work.ID(scope.Subject().ID()), workID("00000000-0000-4000-8000-0000000000a8")
	_, err = admin.Exec(ctx, `
INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
 input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
 risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,$4,$5,'human','planAppDeploy','Application',$6,sha256('input'),sha256('diff'),sha256('plan'),
 '{}','[]',1,1,1,'change','rolling',1,'Applied',now()+interval '1 minute')`,
		ref.OrganizationID, plan, ref.ProjectID, ref.EnvironmentID, actor, app)
	requireOK(t, err)
	_, err = admin.Exec(ctx, `
INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,
 subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,reason)
SELECT org_id,$2,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',$3,
 trust_generation,base_policy_generation,'Held','result-unknown' FROM codename.change_plans WHERE id=$1`, plan, parent, session.ID)
	requireOK(t, err)
}

func checkAdoptionRows(t *testing.T, ctx context.Context, admin *pgx.Conn, parent work.ID, challenge model.ChallengeID) {
	t.Helper()
	var adoptions, consumptions int
	var phase string
	err := admin.QueryRow(ctx, `
SELECT phase::text,
    (SELECT count(*) FROM codename.transition_adoptions WHERE previous_operation_id=$1),
    (SELECT count(*) FROM codename.mfa_consumptions WHERE challenge_id=$2 AND action='applyChangePlan')
FROM codename.operations WHERE id=$1`, parent, work.ID(challenge)).Scan(&phase, &adoptions, &consumptions)
	requireOK(t, err)
	if phase != "Held" || adoptions != 1 || consumptions != 1 {
		t.Fatalf("held phase=%s, adoptions=%d, MFA consumptions=%d", phase, adoptions, consumptions)
	}
}
