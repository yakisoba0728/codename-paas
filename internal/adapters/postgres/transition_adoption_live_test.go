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
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

type adoptionRegistry struct {
	TransitionAdoptions
	// awaited records the reviews Create waited on before its transaction.
	awaited *[]ports.TransitionAdoptionRequest
}

func (r adoptionRegistry) AwaitTransitionReview(_ context.Context, scope model.ScopeRef, operation work.ID, input json.RawMessage) error {
	if r.awaited != nil {
		var refs transitionAdoptionInput
		if err := json.Unmarshal(input, &refs); err != nil {
			return err
		}
		*r.awaited = append(*r.awaited, ports.TransitionAdoptionRequest{Scope: scope, Operation: operation, Resource: refs.Resource, Target: refs.Target})
	}
	return nil
}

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
	app, err := ids.New()
	requireOK(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec)
SELECT org_id,project_id,environment_id,$3,'transition-adoption',spec_digest,spec FROM codename.applications WHERE (org_id,id)=($1,$2)`,
		ref.OrganizationID, workID(applicationA), app)
	requireOK(t, err)
	parent, err := ids.New()
	requireOK(t, err)
	seedHeldAdoption(t, ctx, admin, scope, session, app, parent)
	evidence := fixtureTransitionEvidence(ref, app, parent)
	body, err := json.Marshal(evidence)
	requireOK(t, err)
	diff := sha256.Sum256(body)
	var awaited []ports.TransitionAdoptionRequest
	pendingConfirm := false
	registry := adoptionRegistry{awaited: &awaited, TransitionAdoptions: TransitionAdoptions{
		Review: func(_ context.Context, req ports.TransitionAdoptionRequest) (ports.TransitionAdoptionEvidence, error) {
			if req != evidence.TransitionAdoptionRequest {
				return ports.TransitionAdoptionEvidence{}, errcode.RUN002
			}
			return evidence, nil
		},
		Confirm: func(ctx context.Context, req ports.TransitionAdoptionConfirmation) error {
			if pendingConfirm {
				// The API's answer once the signer still waits for the stored observation.
				return errcode.RUN002
			}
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
	if len(awaited) != 1 || awaited[0] != evidence.TransitionAdoptionRequest {
		t.Fatalf("Create did not wait for the adoption review before its transaction: %+v", awaited)
	}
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
	t.Run("AppliedResolutionExcludesAdoption", func(t *testing.T) {
		markAppliedHeldStop(t, ctx, admin, scope, parent)
		if _, err := service.Apply(ctx, apply); !errors.Is(err, errcode.RES002) {
			t.Fatalf("adoption after resolution Apply: %v, want E-RES-002", err)
		}
		err := api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			return tx.(*tenantTx).lockAdoptionIncident(ctx, parent)
		})
		if !errors.Is(err, errcode.RES002) {
			t.Fatalf("adoption lock after resolution Apply: %v, want E-RES-002", err)
		}
	})
	// N9 R-1: an apply whose confirmation still waits for the stored
	// observation fails before its transaction. The same plan, MFA proof and
	// idempotency key then apply once below.
	pendingConfirm = true
	if _, err := service.Apply(ctx, apply); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("apply while the observation is not stored: %v, want E-RUN-002", err)
	}
	pendingConfirm = false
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
	seedAdoptionIntent(t, ctx, admin, evidence, parent, 2, evidence.Fence)
	signAdoptionIntent(t, ctx, admin, ref.OrganizationID, parent, 2)
	t.Run("ApplicationSerialization", func(t *testing.T) {
		checkAdoptionSerialization(t, ctx, api, admin, scope, session, evidence, work.ID(result.Operation.ID))
	})
	t.Run("SuccessorSignature", func(t *testing.T) {
		checkAdoptionUse(t, ctx, admin, scope, session, evidence, work.ID(result.Operation.ID))
	})
	t.Run("LateCompletionAfterAdoption", func(t *testing.T) {
		assertAdoptedHoldRecordsCompletion(t, ctx, admin, scope, evidence)
	})
}

func markAppliedHeldStop(t *testing.T, ctx context.Context, admin *pgx.Conn, scope ports.TenantScope, parent work.ID) {
	t.Helper()
	plan, err := (id.Random{}).New()
	requireOK(t, err)
	child, err := (id.Random{}).New()
	requireOK(t, err)
	_, err = admin.Exec(ctx, `WITH accepted AS (
    SELECT o.org_id,o.project_id,o.environment_id,o.actor_id,o.authority_ref,o.policy_generation,o.trust_generation
    FROM codename.operations o WHERE (o.org_id,o.id)=($1,$2)
), reviewed AS (
    INSERT INTO codename.change_plans(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
      input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
      risk_level,impact,change_count,phase,expires_at)
    SELECT org_id,$3,project_id,environment_id,actor_id,'human','planResolveHeldOperation','Operation',$2,
      sha256('resolve input'),sha256('resolve diff'),sha256('resolve plan'),' {"resolution":"skip"}','[]',1,
      policy_generation,trust_generation,'sensitive','instant',1,'Applied',now()+interval '1 minute' FROM accepted
    RETURNING id,plan_digest
)
INSERT INTO codename.operations(org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
    action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT a.org_id,$4,a.project_id,a.environment_id,r.id,r.plan_digest,a.actor_id,'Operation',$2,'planResolveHeldOperation',
    'environment','managed',a.authority_ref,a.trust_generation,a.policy_generation FROM accepted a,reviewed r`,
		scope.Ref().OrganizationID, parent, plan, child)
	requireOK(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(ctx, `WITH removed AS (DELETE FROM codename.operations WHERE id=$1)
DELETE FROM codename.change_plans WHERE id=$2`, child, plan)
		requireOK(t, err)
	})
}

func assertAdoptedHoldRecordsCompletion(t *testing.T, ctx context.Context, admin *pgx.Conn, scope ports.TenantScope,
	evidence ports.TransitionAdoptionEvidence) {
	t.Helper()
	_, worker := openWorkFixture(t)
	org, parent := scope.Ref().OrganizationID, evidence.Operation
	_, err := admin.Exec(ctx, `UPDATE codename.operation_steps SET lease_fence=1
WHERE (org_id,operation_id,step_no)=($1,$2,2)`, org, parent)
	requireOK(t, err)
	key := ports.StepKey{OrganizationID: org, OperationID: model.OperationID(parent), Step: 2, TrustGeneration: 1}
	fence := ports.LeaseFence{Key: key, Attempt: 1, Token: 1, WorkDigest: sha256.Sum256([]byte("fixture"))}
	frame := []byte("verified completion after adoption")
	report := ports.VerifiedReport{Session: ports.AgentSessionRef{
		AgentID: workID("00000000-0000-4000-8000-0000000000a6"), SessionID: workID("00000000-0000-4000-8000-0000000000c2"),
		TrustGeneration: 1, EnrollmentGeneration: 1,
	}, Sequence: 1, Digest: sha256.Sum256(frame)}
	receipt := ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{
		Outcome: runtime.OutcomeObserved, Resource: work.ResourceRef{ID: evidence.Resource,
			Generation: work.Generation(evidence.Generation), Fence: work.ResourceFence(evidence.Fence)},
	}}
	requireOK(t, worker.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).RecordNodeReceipt(ctx, fence, receipt, report, evidence.Target, "Completed", 1, 7, "fixture-key", frame, make([]byte, 64))
	}))
	var recorded, settled bool
	requireOK(t, admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.work_receipts r
    WHERE (r.org_id,r.operation_id,r.step_no)=(o.org_id,o.id,2) AND r.phase='Completed'),
    o.phase <> 'Held' OR s.completed_at IS NOT NULL OR EXISTS (SELECT FROM codename.audit_events a
    WHERE (a.org_id,a.operation_id)=(o.org_id,o.id) AND a.action='operation.result-confirmed')
FROM codename.operations o JOIN codename.operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
WHERE (o.org_id,o.id,s.step_no)=($1,$2,2)`, org, parent).Scan(&recorded, &settled))
	if !recorded || settled {
		t.Fatalf("after adoption: receipt recorded=%v, parent advanced=%v", recorded, settled)
	}
}

func signAdoptionIntent(t *testing.T, ctx context.Context, admin *pgx.Conn, org, operation work.ID, step int) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.signed_envelopes(org_id,operation_id,step_no,sequence_no,key_id,signature)
VALUES ($1,$2,$3,1,'transition-test',decode(repeat('ab',64),'hex'))`, org, operation, step)
	requireOK(t, err)
}

func fixtureTransitionEvidence(ref model.ScopeRef, app, parent work.ID) ports.TransitionAdoptionEvidence {
	return ports.TransitionAdoptionEvidence{
		TransitionAdoptionRequest: ports.TransitionAdoptionRequest{Scope: ref, Operation: parent,
			Resource: work.ID{22}, Target: workID("00000000-0000-4000-8000-0000000000a5")},
		PreviousAgent: work.ID{22}, Agent: work.ID{23}, Session: work.ID{24}, Revision: work.ID{25},
		Application: app, Placement: work.ID{26},
		Generation: 1, Fence: 2, Trust: 1, Enrollment: 2, Sequence: 3, ObservedAt: time.Now().UTC(),
		PreviousWork: work.Digest{1}, Report: work.Digest{2},
	}
}

func seedHeldAdoption(t *testing.T, ctx context.Context, admin *pgx.Conn, scope ports.TenantScope, session ports.HumanSession, app, parent work.ID) {
	t.Helper()
	ref := scope.Ref()
	plan, err := (id.Random{}).New()
	requireOK(t, err)
	actor := work.ID(scope.Subject().ID())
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

func checkAdoptionUse(t *testing.T, ctx context.Context, admin *pgx.Conn, scope ports.TenantScope, session ports.HumanSession,
	evidence ports.TransitionAdoptionEvidence, adoption work.ID,
) {
	t.Helper()
	ref := scope.Ref()
	signer, err := Open(ctx, fixtureDSN(t, Signer), Signer, 2)
	requireOK(t, err)
	defer signer.Close()
	const step = 2
	const sequence = 1
	signature := make([]byte, 64)
	var operations [3]work.ID
	for i := range operations {
		operations[i], err = (id.Random{}).New()
		requireOK(t, err)
		seedHeldAdoption(t, ctx, admin, scope, session, evidence.Application, operations[i])
		seedAdoptionIntent(t, ctx, admin, evidence, operations[i], step, evidence.Fence+uint64(i)+1)
	}
	sign := func(i int, barrier func() error, finish error) error {
		key := ports.StepKey{OrganizationID: ref.OrganizationID, OperationID: model.OperationID(operations[i]), Step: step, TrustGeneration: 1}
		return signer.InSigningStep(ctx, ref.InstallationID, key, func(tx *SigningStepTx) error {
			baseline, err := tx.ConnectorBaseline(ctx, KubernetesStepEvidence{ManagedStepEvidence: ManagedStepEvidence{
				Project: ref.ProjectID, Environment: ref.EnvironmentID, Target: evidence.Target, Service: evidence.Resource,
				Fence: evidence.Fence + uint64(i) + 1,
			}})
			if err != nil {
				return err
			}
			if err := tx.UseTransitionBaseline(baseline); err != nil {
				return err
			}
			if barrier != nil {
				if err := barrier(); err != nil {
					return err
				}
			}
			if err := tx.StoreSignature(ctx, sequence, "transition-test", signature); err != nil {
				return err
			}
			return finish
		})
	}
	rejected := errors.New("reject the signature transaction")
	if err := sign(0, nil, rejected); !errors.Is(err, rejected) {
		t.Fatalf("signature transaction was not rolled back: %v (%v)", err, errors.Unwrap(err))
	}
	assertAdoptionUse(t, ctx, admin, adoption, operations, work.ID{})

	winner := operations[competeForAdoptionUse(t, ctx, func(i int, barrier func() error) error {
		return sign(i, barrier, nil)
	})]
	assertAdoptionUse(t, ctx, admin, adoption, operations, winner)
	checkAdoptionSuccessorReceipts(t, ctx, admin, adoption, operations, winner, func() error { return sign(2, nil, nil) })
	assertAdoptionUsePrivileges(t, ctx, admin, ref.OrganizationID)
}

func checkAdoptionSuccessorReceipts(t *testing.T, ctx context.Context, admin *pgx.Conn, adoption work.ID,
	operations [3]work.ID, winner work.ID, attempt func() error,
) {
	t.Helper()
	for _, phase := range []string{"Rejected", "Completed"} {
		t.Run(phase, func(t *testing.T) {
			_, err := admin.Exec(ctx, `
INSERT INTO codename.work_receipts(org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,
 phase,observed_generation,result_code,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
SELECT org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,$2,resource_generation,'E-RUN-002',1,
 sha256('receipt'),sha256('receipt'),'receipt','fixture',$3 FROM codename.step_signing_intents WHERE operation_id=$1`, winner, phase, make([]byte, 64))
			requireOK(t, err)
			t.Cleanup(func() {
				_, err := admin.Exec(ctx, `DELETE FROM codename.work_receipts WHERE operation_id=$1 AND phase=$2`, winner, phase)
				requireOK(t, err)
			})
			if err := attempt(); !errors.Is(err, errcode.RUN002) {
				t.Fatalf("a signed successor with %s receipt permitted another signature: %v", phase, err)
			}
			assertAdoptionUse(t, ctx, admin, adoption, operations, winner)
		})
	}
}

func competeForAdoptionUse(t *testing.T, ctx context.Context, attempt func(int, func() error) error) int {
	t.Helper()
	ready := make(chan struct{}, 2)
	start := make(chan struct{})
	type result struct {
		index int
		err   error
	}
	results := make(chan result, 2)
	barrier := func() error {
		ready <- struct{}{}
		select {
		case <-start:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	for i := range 2 {
		go func() { results <- result{i, attempt(i, barrier)} }()
	}
	for range 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			close(start)
			t.Fatal(ctx.Err())
		}
	}
	close(start)
	winner := -1
	for range 2 {
		result := <-results
		if result.err == nil && winner < 0 {
			winner = result.index
		} else if !errors.Is(result.err, errcode.RUN002) {
			t.Fatalf("second signature accepted or returned an unexpected error: %v (%v)", result.err, errors.Unwrap(result.err))
		}
	}
	if winner < 0 {
		t.Fatal("both competing signatures were denied")
	}
	return winner
}

func seedAdoptionIntent(t *testing.T, ctx context.Context, admin *pgx.Conn, evidence ports.TransitionAdoptionEvidence,
	operation work.ID, step int, fence uint64,
) {
	t.Helper()
	var agent work.ID
	err := admin.QueryRow(ctx, `SELECT id FROM codename.agents WHERE (org_id,target_id)=($1,$2)`, evidence.Scope.OrganizationID, evidence.Target).Scan(&agent)
	requireOK(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.operation_steps(org_id,operation_id,step_no,attempt,work_digest,target_id,agent_id)
VALUES ($1,$2,$3,1,sha256('fixture'),$4,$5)`, evidence.Scope.OrganizationID, operation, step, evidence.Target, agent)
	requireOK(t, err)
	_, err = admin.Exec(ctx, `
INSERT INTO codename.step_signing_intents(org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
 resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
 policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES ($1,$2,$3,1,1,$4,$5,'cluster-connector',$6,1,$7,sha256('fixture'),sha256(uuid_send($2)||int4send($3)),
 'EnsureRevision','fixture',now()-interval '100 seconds',now()-interval '90 seconds',1,1,1,1)`,
		evidence.Scope.OrganizationID, operation, step, evidence.Target, agent, evidence.Resource, fence)
	requireOK(t, err)
}

func assertAdoptionUse(t *testing.T, ctx context.Context, admin *pgx.Conn, adoption work.ID, operations [3]work.ID, winner work.ID) {
	t.Helper()
	var signed, used int
	var exact bool
	err := admin.QueryRow(ctx, `SELECT
    (SELECT count(*) FROM codename.signed_envelopes WHERE operation_id IN ($2,$3,$4)),
    (SELECT count(*) FROM codename.transition_adoption_uses WHERE adoption_operation_id=$1),
    EXISTS(SELECT FROM codename.transition_adoption_uses u JOIN codename.signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
           WHERE u.adoption_operation_id=$1 AND u.operation_id=$5 AND u.signed_at=e.signed_at)`,
		adoption, operations[0], operations[1], operations[2], winner).Scan(&signed, &used, &exact)
	requireOK(t, err)
	if winner == (work.ID{}) && (signed != 0 || used != 0) || winner != (work.ID{}) && (signed != 1 || used != 1 || !exact) {
		t.Fatalf("invalid successor ledger: envelopes=%d uses=%d winner=%v exact=%v", signed, used, winner, exact)
	}
}

func assertAdoptionUsePrivileges(t *testing.T, ctx context.Context, admin *pgx.Conn, org work.ID) {
	t.Helper()
	for _, role := range []Role{API, Worker, Signer} {
		store, err := Open(ctx, fixtureDSN(t, role), role, 1)
		requireOK(t, err)
		t.Cleanup(store.Close)
		statements := []string{"UPDATE transition_adoption_uses SET signed_at=now()", "DELETE FROM transition_adoption_uses"}
		if role != Signer {
			statements = append(statements, "INSERT INTO transition_adoption_uses DEFAULT VALUES")
		}
		for _, stmt := range statements {
			err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", org.String()); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, stmt)
				return err
			})
			requireState(t, err, "42501")
		}
	}
	var forced bool
	requireOK(t, admin.QueryRow(ctx, `SELECT relrowsecurity AND relforcerowsecurity FROM pg_class
WHERE oid='codename.transition_adoption_uses'::regclass`).Scan(&forced))
	if !forced {
		t.Fatal("the transition use ledger did not force tenant isolation")
	}
}
