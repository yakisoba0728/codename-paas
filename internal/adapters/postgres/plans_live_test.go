package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/domain/placement"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPlanAcceptsWithActualRoleAndReplays(t *testing.T) {
	ctx, store := openFixture(t, API)
	ref := scopeA.Ref()
	ref.ProjectID = workID(projectA)
	ref.EnvironmentID = workID("00000000-0000-4000-8000-0000000000a3")
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeEnvironment, ref)
	requireOK(t, err)
	app := workID("00000000-0000-4000-8000-0000000000a8")
	session := seedPlanSession(t, ctx, store, scope)
	key := secretvalue.New([]byte("0123456789abcdef0123456789abcdef"))
	defer key.Destroy()
	var applies int
	const action = "planAppDeploy"
	registry := ports.PlanRegistryStub{action: func(context.Context, ports.TenantTx, model.ChangePlan) error {
		applies++
		return nil
	}}
	backend, err := NewIdentityStore(store, ref.InstallationID, key)
	requirePlanSQL(t, err)
	ctx = backend.WithSession(ctx, session)
	evaluator := func(_ context.Context, _ ports.TenantTx, action model.Action, resource ports.ScopedResource, _ json.RawMessage) (PlanEvaluation, error) {
		resource.Resource.Generation = 1
		return PlanEvaluation{Resource: resource, Risk: model.RiskChange,
			Changes: []plans.ChangeUnit{{Target: app, Transition: action}}}, nil
	}
	service, err := plans.New(backend, NewPlanStore(backend, evaluator), registry, backend, clock.Real{}, id.Random{},
		unusedStepUp{}, func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
			return errcode.APPROVAL001
		}, key)
	requireOK(t, err)

	create := plans.CreateRequest{Scope: scope, RequestID: model.RequestID{1}, Action: action, Target: app,
		Input: map[string]any{"baseGeneration": 1}, IdempotencyKey: "create-deployment-plan"}
	plan, err := service.Create(ctx, create)
	requirePlanSQL(t, err)
	same, err := service.Create(ctx, create)
	requirePlanSQL(t, err)
	if same != plan {
		t.Fatal("계획 멱등 재생 결과 불일치")
	}
	located, err := store.PlanScope(ctx, ref.InstallationID, scope.Subject(), plan.ID)
	requirePlanSQL(t, err)
	if located != scope {
		t.Fatal("정식 계획 URI의 범위 불일치")
	}
	get, err := service.Get(ctx, located, model.RequestID{2}, plan.ID)
	requirePlanSQL(t, err)
	if get.Digest != plan.Digest {
		t.Fatal("PostgreSQL 왕복 중 계획 digest 변경")
	}
	apply := plans.ApplyRequest{Scope: scope, RequestID: model.RequestID{3}, PlanID: plan.ID,
		IfMatch: plans.ETag(work.Digest{1}), IdempotencyKey: "apply-deployment-plan", Session: session}
	if _, err := service.Apply(ctx, apply); !errors.Is(err, errcode.PLAN001) {
		requirePlanSQL(t, err)
		t.Fatal("잘못된 If-Match가 적용됨")
	}
	apply.IfMatch = plans.ETag(plan.Digest)
	result, err := service.Apply(ctx, apply)
	requirePlanSQL(t, err)
	workerCtx, worker := openWorkFixture(t)
	accepted := []model.OperationID{result.Operation.ID}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(workerCtx), 10*time.Second)
		defer cancel()
		requirePlanSQL(t, worker.inWorkerTx(cleanup, ref.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
			org := postgresID(ref.OrganizationID)
			for _, operation := range accepted {
				if _, err := tx.Exec(cleanup, "DELETE FROM outbox WHERE org_id = $1 AND operation_id = $2", org, postgresID(work.ID(operation))); err != nil {
					return err
				}
			}
			_, err := tx.Exec(cleanup, "UPDATE dispatch_organizations SET next_check_at = now() + interval '1 hour' WHERE org_id = $1", org)
			return err
		}))
	})
	replay, err := service.Apply(ctx, apply)
	requirePlanSQL(t, err)
	presentation, err := store.PlanDisplay(ctx, scope, result.Plan)
	requirePlanSQL(t, err)
	if applies != 1 || !replay.Replayed || result.Operation.ID != replay.Operation.ID || presentation.Operation != result.Operation.ID {
		t.Fatal("적용·outbox 접수 멱등 재생 불일치")
	}
	t.Log("API DB 역할: 계획 생성·정식 URI 조회·If-Match 거부·적용·outbox 멱등 재생 통과")
	run := acceptFixtureRelease(t, ctx, store, scope, app, session, key, backend, result.Operation)
	accepted = append(accepted, run.Operation.ID)
	verifyFixtureRollout(t, workerCtx, store, worker, scope, app, run.Operation.ID, 2, work.ID{22})
	const nextGeneration = 3
	replacement := work.ID{31}
	next := acceptFixtureReplacement(t, ctx, store, scope, app, session, key, backend, replacement, 2)
	accepted = append(accepted, next.Operation.ID)
	verifyFixtureRollout(t, workerCtx, store, worker, scope, app, next.Operation.ID, nextGeneration, replacement)
	accepted = append(accepted, verifyCancelledBeforeStart(t, ctx, workerCtx, store, worker, scope, app, session, key, backend))
	verifyPostgresWebhook(t, ctx, store, worker, scope, app)

}

func acceptFixtureRelease(t *testing.T, ctx context.Context, store *Store, scope ports.TenantScope, app work.ID,
	session ports.HumanSession, key secretvalue.Value, backend *IdentityStore, source model.Operation) plans.ApplyResult {
	t.Helper()
	revision := work.ID{22}
	ref := scope.Ref()
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		org, project, environment, application := postgresID(ref.OrganizationID), postgresID(ref.ProjectID),
			postgresID(ref.EnvironmentID), postgresID(app)
		q := sqlgen.New(tx)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: org, SubjectID: postgresID(work.ID(scope.Subject().ID()))}); err != nil {
			return err
		}
		registry, artifact, service, group := postgresID(work.ID{21}), postgresID(work.ID{23}), postgresID(work.ID{24}), postgresID(work.ID{25})
		placement := postgresID(work.ID{26})
		statements := []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO registry_accounts (org_id,id,name,origin,repository) VALUES ($1,$2,'fixture','https://registry.example.test','demo')", []any{org, registry}},
			{"INSERT INTO artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms) VALUES ($1,$2,$3,$4,$5,$6,sha256('fixture'::bytea),ARRAY['linux/amd64'])", []any{org, project, environment, application, artifact, registry}},
			{"INSERT INTO revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id) VALUES ($1,$2,$3,$4,$5,sha256('fixture'::bytea),'{}',$6,$7)", []any{org, project, environment, application, postgresID(revision), postgresID(work.ID(source.ID)), postgresID(work.ID(source.PlanID))}},
			{"INSERT INTO revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id) VALUES ($1,$2,$3,$4,$5,$6)", []any{org, project, environment, application, postgresID(revision), artifact}},
			{"INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec) VALUES ($1,$2,$3,$4,$5,'r4d-web','replicated','{}')", []any{org, project, environment, application, service}},
			{"INSERT INTO placement_groups (org_id,id,name,runtime) VALUES ($1,$2,'fixture','docker')", []any{org, group}},
			{"INSERT INTO placement_group_grants (org_id,project_id,environment_id,group_id) VALUES ($1,$2,$3,$4)", []any{org, project, environment, group}},
			{"INSERT INTO placement_group_targets (org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'docker')", []any{org, group, mustID("00000000-0000-4000-8000-0000000000a5")}},
			{"INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas) VALUES ($1,$2,$3,$4,$5,$6,$7,'default',1)", []any{org, project, environment, application, placement, service, group}},
		}
		for _, statement := range statements {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	})
	requirePlanSQL(t, err)
	ai := seedDeploymentToken(t, ctx, store, scope, app)
	deployments := DeploymentStore{}
	stores := deploy.Store{Plans: NewPlanStore(backend, deployments.Evaluate), Deployments: deployments}
	freshMFA := &stepUpFixture{}
	planner, err := plans.New(backend, stores, stores.Registry(nil), backend, clock.Real{}, id.Random{},
		freshMFA, func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
			return errcode.APPROVAL001
		}, key)
	requirePlanSQL(t, err)
	plan, err := planner.Create(ctx, plans.CreateRequest{Scope: ai, RequestID: model.RequestID{4}, Action: deploy.Action,
		Target: app, Input: deploy.Request{BaseGeneration: 1, RevisionRef: &revision}, IdempotencyKey: "revision-deployment-plan"})
	requirePlanSQL(t, err)
	if plan.Phase != model.PlanAwaitingApproval {
		t.Fatalf("보호 환경 AI 계획이 사람 승인 대기 상태가 아님: %v", plan.Phase)
	}
	request := plans.ApplyRequest{Scope: ai, RequestID: model.RequestID{5}, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest),
		IdempotencyKey: "apply-revision-deployment"}
	_, err = planner.Apply(ctx, request)
	wantError(t, err, errcode.APPROVAL001)
	orgScope, err := model.NewTenantScope(scope.Subject(), work.ScopeOrganization, scopeA.Ref())
	requireOK(t, err)
	approvals, err := store.ReleaseApprovals(ctx, ports.ReleaseQuery{Scope: orgScope, Limit: 50, AsOf: time.Now()})
	requirePlanSQL(t, err)
	if len(approvals) != 1 || approvals[0].Plan != plan.ID {
		t.Fatalf("사람 승인 대기 기록 불일치: %+v", approvals)
	}
	item := plans.ApprovalItem{ID: approvals[0].ID, PlanID: plan.ID, Digest: plan.Digest}
	intent, err := plans.ApprovalIntent(scope.Ref(), []plans.ApprovalItem{item}, false)
	requireOK(t, err)
	proof := seedStepUp(t, ctx, store, scope, session, intent, freshMFA)
	defer proof.Destroy()
	decision := plans.ApprovalRequest{Scope: scope, RequestID: model.RequestID{6}, Session: session,
		Proof: proof, Items: []plans.ApprovalItem{item}, IdempotencyKey: "fixture-approve-release"}
	requirePlanSQL(t, planner.DecideApproval(ctx, decision))
	requirePlanSQL(t, planner.DecideApproval(ctx, decision))
	request.ApprovalID = approvals[0].ID
	accepted, err := planner.Apply(ctx, request)
	requirePlanSQL(t, err)
	display, err := store.PlanDisplay(ctx, ai, accepted.Plan)
	requirePlanSQL(t, err)
	t.Log("PostgreSQL 승인 증거: 적용 전 거부, 사람 승인 및 재생, 승인 1회 소비 통과")
	if display.Release != work.ID(accepted.Operation.ID) || len(display.Differences) == 0 {
		t.Fatal("검토 계획과 릴리스가 연결되지 않음")
	}
	return accepted
}

func acceptFixtureReplacement(t *testing.T, ctx context.Context, store *Store, scope ports.TenantScope, app work.ID,
	session ports.HumanSession, key secretvalue.Value, backend *IdentityStore, revision work.ID, base work.Generation) plans.ApplyResult {
	t.Helper()
	initial := postgresID(work.ID{22})
	requirePlanSQL(t, store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, txn ports.TenantTx) error {
		tx := txn.(*tenantTx).raw
		org, next := postgresID(scope.Ref().OrganizationID), postgresID(revision)
		if _, err := tx.Exec(ctx, `
			INSERT INTO revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id)
			SELECT org_id,project_id,environment_id,application_id,$3,sha256('replacement'::bytea),immutable_spec,origin_operation_id,origin_plan_id
			FROM revisions WHERE org_id=$1 AND id=$2`, org, initial, next); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
			SELECT org_id,project_id,environment_id,application_id,$3,artifact_id
			FROM revision_artifacts WHERE org_id=$1 AND revision_id=$2`, org, initial, next)
		return err
	}))
	deployments := DeploymentStore{}
	stores := deploy.Store{Plans: NewPlanStore(backend, deployments.Evaluate), Deployments: deployments}
	planner, err := plans.New(backend, stores, stores.Registry(nil), backend, clock.Real{}, id.Random{}, unusedStepUp{},
		func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
			return errcode.APPROVAL001
		}, key)
	requireOK(t, err)
	plan, err := planner.Create(ctx, plans.CreateRequest{Scope: scope, RequestID: model.RequestID{byte(3*base + 1)}, Action: deploy.Action, Target: app,
		Input:          deploy.Request{BaseGeneration: base, RevisionRef: &revision, PlacementRefs: []work.ID{{26}}},
		IdempotencyKey: fmt.Sprintf("replacement-plan-%d", base)})
	requirePlanSQL(t, err)
	accepted, err := planner.Apply(ctx, plans.ApplyRequest{Scope: scope, RequestID: model.RequestID{byte(3*base + 2)}, PlanID: plan.ID,
		Session: session, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: fmt.Sprintf("replacement-apply-%d", base)})
	requirePlanSQL(t, err)
	return accepted
}

func verifyFixtureRollout(t *testing.T, ctx context.Context, api, worker *Store, scope ports.TenantScope, app work.ID,
	operation model.OperationID, generation work.Generation, revision work.ID) {
	t.Helper()
	actor, err := model.NewSubject(model.SubjectID{29}, model.SubjectSystem)
	requireOK(t, err)
	system, err := model.NewTenantScope(actor, work.ScopeEnvironment, scope.Ref())
	requireOK(t, err)
	target := releases.Target{Ref: work.TargetRef{
		Kind: work.RuntimeDocker, AgentID: workID("00000000-0000-4000-8000-0000000000a6"),
		TargetID: workID("00000000-0000-4000-8000-0000000000a5"),
	}, ResourceID: work.ID{30}, HostID: workID("00000000-0000-4000-8000-0000000000a4")}
	reservations := ReservationStore{Store: worker, IDs: id.Random{}, Capacity: func(context.Context, ports.TenantTx, work.ID) ([]placement.Candidate, error) {
		return []placement.Candidate{{
			Eligible: true, Free: placement.Capacity{CPUMillis: 500, MemoryBytes: 4096},
			Target: inventory.Target{NodeID: target.HostID, Ref: target.Ref,
				Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29.10.1"}},
		}}, nil
	}}
	request := placement.Request{PlacementID: work.ID{26}, Runtime: work.RuntimeDocker, Replicas: 1,
		Demand: placement.Capacity{CPUMillis: 50, MemoryBytes: 1024}}
	assigned, err := reservations.Reserve(ctx, system, operation, request.PlacementID, func(snapshot placement.Snapshot) (placement.Plan, error) {
		return placement.Resolve(request, snapshot)
	})
	requirePlanSQL(t, err)
	repeat, err := reservations.Reserve(ctx, system, operation, request.PlacementID, func(placement.Snapshot) (placement.Plan, error) {
		return placement.Plan{}, errors.New("이미 커밋된 예약이 다시 계산됨")
	})
	requirePlanSQL(t, err)
	if !assigned.Equal(repeat) || len(repeat.Slots) != 1 || repeat.Slots[0].Target != target.Ref {
		t.Fatalf("예약 재생 상태 불일치: %+v", repeat)
	}
	if len(assigned.Reservations) != 1 || assigned.Reservations[0].Temporary != (generation > 2) {
		t.Fatalf("예상한 슬롯 예약 방식과 다름: %+v", assigned.Reservations)
	}
	plan := releases.Plan{OperationID: work.ID(operation), Generation: generation, Fence: work.ResourceFence(generation),
		Deployments: []releases.Deployment{{PlacementID: work.ID{26}, Targets: []releases.Target{target},
			Revision: releases.Revision{ID: revision, Digest: work.Digest{1}},
		}},
	}
	verifyRejectedRollout(t, ctx, worker, system, app, plan)
	requirePlanSQL(t, worker.UpdateRollout(ctx, system, app, func(state *releases.State) error { return state.Start(plan) }))
	var picked releases.Command
	for _, phase := range []releases.Phase{releases.Prepare, releases.Verify, releases.Shift, releases.Drain} {
		requirePlanSQL(t, worker.UpdateRollout(ctx, system, app, func(state *releases.State) error {
			command, found, err := state.Next(plan.OperationID)
			if err == nil && (!found || command.Token.Phase != phase) {
				return errors.New("복원된 다음 단계 불일치")
			}
			picked = command
			return err
		}))
		if phase == releases.Drain {
			wantError(t, reservations.CompleteDrain(ctx, system, app, request.PlacementID, picked.Token), errcode.WORK001)
		}
		requirePlanSQL(t, worker.UpdateRollout(ctx, system, app, func(state *releases.State) error {
			return state.Record(releases.Result{Token: picked.Token, Effect: releases.Succeeded, ObservedAt: time.Now()})
		}))
	}
	for range 2 {
		requirePlanSQL(t, reservations.CompleteDrain(ctx, system, app, request.PlacementID, picked.Token))
	}
	query := ports.ReleaseQuery{Scope: scope, Application: app, ID: plan.OperationID, Limit: 1, AsOf: time.Now()}
	verifyRolloutReadScope(t, ctx, api, worker, query, operation)
	rows, err := api.Releases(ctx, query)
	requirePlanSQL(t, err)
	if len(rows) != 1 || rows[0].Phase != "Ready" || len(rows[0].Targets) != 1 || rows[0].Targets[0].Phase != "Ready" {
		t.Fatalf("저장된 관측 결과 불일치: %+v", rows)
	}
	query.ID = revision
	revisions, err := api.Revisions(ctx, query)
	requirePlanSQL(t, err)
	if len(revisions) != 1 || len(revisions[0].Artifacts) != 1 {
		t.Fatal("승인한 리비전을 재조회할 수 없음")
	}
	t.Log("실제 PostgreSQL: R4-C 배포 검토·승인된 릴리스 기록·worker 체크포인트·대상 관측 조회 통과")
}

func verifyRejectedRollout(t *testing.T, ctx context.Context, store *Store, scope model.TenantScope, app work.ID, plan releases.Plan) {
	t.Helper()
	interrupted := errors.New("fixture interrupted before committing rollout")
	wantError(t, store.UpdateRollout(ctx, scope, app, func(state *releases.State) error {
		if err := state.Start(plan); err != nil {
			return err
		}
		return interrupted
	}), interrupted)
	wrongGeneration := plan
	wrongGeneration.Generation++
	wrongGeneration.Fence++
	wantError(t, store.UpdateRollout(ctx, scope, app, func(state *releases.State) error {
		return state.Start(wrongGeneration)
	}), errcode.AGENT003)
}

func verifyRolloutReadScope(t *testing.T, ctx context.Context, api, worker *Store, query ports.ReleaseQuery, operation model.OperationID) {
	t.Helper()
	ref, actor := query.Scope.Ref(), query.Scope.Subject()
	observed, err := api.ReleaseOperation(ctx, ref.InstallationID, actor, operation)
	requirePlanSQL(t, err)
	if observed.FinishedAt == nil || observed.Operation.Status.Phase != model.OperationSucceeded {
		t.Fatal("종료된 롤아웃의 실제 작업 상태가 기록되지 않음")
	}
	_, err = api.ReleaseOperation(ctx, ref.InstallationID, actor, model.OperationID{91})
	wantError(t, err, errcode.RES001)
	_, err = api.ReleaseOperation(ctx, work.ID{91}, actor, operation)
	wantError(t, err, errcode.RES001)
	_, err = api.PlanScope(ctx, ref.InstallationID, actor, model.PlanID{91})
	wantError(t, err, errcode.RES001)
	_, err = worker.Releases(ctx, query)
	wantError(t, err, errcode.REQ006)
	query.Application = work.ID{91}
	_, err = api.Releases(ctx, query)
	wantError(t, err, errcode.RES001)
}

func seedPlanSession(t *testing.T, ctx context.Context, store *Store, scope ports.TenantScope) ports.HumanSession {
	t.Helper()
	sessionID, err := (id.Random{}).New()
	requireOK(t, err)
	session := ports.HumanSession{ID: sessionID, Subject: scope.Subject().ID(), ExpiresAt: time.Now().Add(time.Hour)}
	mac := sha256.Sum256(sessionID[:])
	err = store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.subject_id', $1, true)", work.ID(session.Subject).String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO human_sessions (id, user_id, session_mac, credential_generation, trust_generation,
				authenticated_at, recent_mfa_at, last_seen_at, expires_at)
			VALUES ($1, $2, $3, 1, 1, now(), now(), now(), $4)
		`, postgresID(session.ID), postgresID(work.ID(session.Subject)), mac[:], session.ExpiresAt)
		return err
	})
	requirePlanSQL(t, err)
	return session
}

func requirePlanSQL(t *testing.T, err error) {
	t.Helper()
	var detail *pgconn.PgError
	if errors.As(err, &detail) {
		t.Fatalf("%v (%s %s)", err, detail.Code, detail.Message)
	}
	requireOK(t, err)
}

type unusedStepUp struct{}

func (unusedStepUp) Begin(context.Context, ports.HumanSession, ports.ActionIntent, []ports.Digest) (ports.StepUpChallenge, error) {
	return ports.StepUpChallenge{}, errcode.AUTH003
}

func (unusedStepUp) Verify(context.Context, ports.HumanSession, ports.ChallengeID, ports.MFAEvidence) (ports.StepUpToken, error) {
	return ports.StepUpToken{}, errcode.AUTH003
}

func (unusedStepUp) ConsumeInTx(context.Context, ports.TenantTx, ports.HumanSession, ports.ActionIntent, ports.StepUpToken) (ports.StepUpReceipt, error) {
	return ports.StepUpReceipt{}, errcode.AUTH003
}

func seedDeploymentToken(t *testing.T, ctx context.Context, store *Store, human ports.TenantScope, app work.ID) ports.TenantScope {
	t.Helper()
	token := work.ID{41}
	ref := human.Ref()
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		org, owner := postgresID(ref.OrganizationID), postgresID(work.ID(human.Subject().ID()))
		if err := sqlgen.New(tx).SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: org, SubjectID: owner}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO api_tokens (org_id, id, project_id, environment_id, application_id, issued_by, kind,
				scope_names, max_risk, toolsets, credential_generation, trust_generation, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,'ai',ARRAY['releases:write','operations:read'],'change',ARRAY['deploy','read'],1,1,now()+interval '1 hour')
		`, org, postgresID(token), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(app), owner)
		return err
	})
	requirePlanSQL(t, err)
	subject, err := model.NewSubject(model.SubjectID(token), model.SubjectAutomation)
	requireOK(t, err)
	scope, err := model.NewTenantScope(subject, work.ScopeEnvironment, ref)
	requireOK(t, err)
	return scope
}

type stepUpFixture struct {
	unusedStepUp
	id model.ChallengeID
}

func seedStepUp(t *testing.T, ctx context.Context, store *Store, scope ports.TenantScope, session ports.HumanSession,
	intent ports.ActionIntent, fixture *stepUpFixture) secretvalue.Value {
	t.Helper()
	challenge, err := (id.Random{}).New()
	requireOK(t, err)
	fixture.id = model.ChallengeID(challenge)
	raw := []byte(challenge.String())
	mac := sha256.Sum256(raw)
	err = store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.session_id',$1,true), set_config('app.subject_id',$2,true)",
			session.ID.String(), work.ID(scope.Subject().ID()).String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO step_up_challenges (id,session_id,operation_id,request_digest,challenge_expires_at,verified_at,proof_mac,proof_expires_at)
			VALUES ($1,$2,$3,$4,now()+interval '1 minute',now(),$5,now()+interval '1 minute')
		`, postgresID(work.ID(fixture.id)), postgresID(session.ID), string(intent.Action), intent.Digest[:], mac[:])
		return err
	})
	requirePlanSQL(t, err)
	return secretvalue.New(raw)
}

func (f *stepUpFixture) ConsumeInTx(ctx context.Context, txn ports.TenantTx, session ports.HumanSession,
	intent ports.ActionIntent, proof ports.StepUpToken) (ports.StepUpReceipt, error) {
	db := txn.(*tenantTx)
	var mac work.Digest
	if err := proof.Reveal(func(value []byte) error {
		mac = sha256.Sum256(value)
		return nil
	}); err != nil {
		return ports.StepUpReceipt{}, err
	}
	// Only the fixture supplies the proof. The consumption row and its uniqueness are real.
	return db.consumeApprovalFixture(ctx, f.id, session, intent, mac)
}

func (db *tenantTx) consumeApprovalFixture(ctx context.Context, id model.ChallengeID,
	session ports.HumanSession, intent ports.ActionIntent, mac work.Digest) (ports.StepUpReceipt, error) {
	if db.session.scope.Subject().ID() != session.Subject || id == (model.ChallengeID{}) {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	if err := db.queries.BindIdentitySession(ctx, postgresID(session.ID)); err != nil {
		return ports.StepUpReceipt{}, err
	}
	challenge, err := db.queries.FindStepUpProof(ctx, mac[:])
	if err != nil {
		return ports.StepUpReceipt{}, err
	}
	now := time.Now()
	if challenge.ID != postgresID(work.ID(id)) || challenge.SessionID != postgresID(session.ID) ||
		digestValue(challenge.RequestDigest) != intent.Digest || !challenge.ProofExpiresAt.Time.After(now) {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	count, err := db.queries.ConsumeStepUpProof(ctx, sqlgen.ConsumeStepUpProofParams{
		ChallengeID: challenge.ID, SessionID: challenge.SessionID, ConsumedAt: timestamp(now),
		Action: pgtype.Text{String: string(intent.Action), Valid: true}, ActionIntentDigest: intent.Digest[:],
	})
	if err == nil && count != 1 {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	return ports.StepUpReceipt{ChallengeID: id, ConsumedAt: now}, err
}
