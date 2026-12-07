//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) checkHeldExecution(t *testing.T, admin *pgx.Conn, ctx context.Context, backend *postgres.IdentityStore,
	auth *identity.Service, scope model.TenantScope, session ports.HumanSession, clock *testClock,
	app, healthy work.ID, appPath, token string, approver *planApprover) {
	t.Helper()
	// The REST process uses wall time while these MFA proofs advance the fixture clock.
	for _, bearer := range []string{token, approver.token} {
		credential := secretvalue.New([]byte(bearer))
		_, err := auth.AuthenticateSession(ctx, credential)
		credential.Destroy()
		require(t, err)
	}
	ref := scope.Ref()
	var placement string
	require(t, admin.QueryRow(ctx, "SELECT id::text FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='default'",
		ref.OrganizationID.String(), app.String()).Scan(&placement))
	route := seedHeldDockerRoute(t, ctx, admin, ref, app)
	worker, err := postgres.OpenWorker(ctx, f.workerDSN, ref.InstallationID, 4, time.Minute)
	require(t, err)
	defer worker.Close()
	system, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	for i, tc := range []struct {
		name       string
		resolution deploy.Resolution
		reason     model.OperationReason
	}{
		{"skip", deploy.Skip, model.ReasonRiskEscalated},
		{"rollback", deploy.Rollback, model.ReasonRiskEscalated},
		{"skip after policy change", deploy.Skip, model.ReasonPolicyChanged},
		{"skip after principal revocation", deploy.Skip, model.ReasonPrincipalRevoked},
	} {
		resolution := tc.resolution
		t.Run(tc.name, func(t *testing.T) {
			var generation int64
			require(t, admin.QueryRow(ctx, "SELECT generation FROM codename.applications WHERE org_id=$1 AND id=$2",
				ref.OrganizationID.String(), app.String()).Scan(&generation))
			original := f.createHeldParent(t, appPath, token, placement, healthy, generation)
			issued := 0
			dispatch := heldExecutionDispatch(worker, system, ref, original, &issued, func(ctx context.Context) {
				var phase string
				require(t, admin.QueryRow(ctx, "SELECT phase::text FROM codename.operations WHERE org_id=$1 AND id=$2",
					ref.OrganizationID.String(), work.ID(original).String()).Scan(&phase))
				if phase != "Cancelled" {
					t.Fatalf("rollout resolver ran before the held parent stopped: %s", phase)
				}
			})
			notice := func(operation model.OperationID) ports.DispatchNotice {
				return ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ref.OrganizationID},
					OperationID: operation, Step: 1, TrustGeneration: 1}
			}
			if tc.reason == model.ReasonRiskEscalated {
				require(t, dispatch(ctx, notice(original)))
			} else {
				_, err := admin.Exec(ctx, "UPDATE codename.operations SET phase='Held',reason=$3 WHERE (org_id,id)=($1,$2)",
					ref.OrganizationID, work.ID(original), string(tc.reason))
				require(t, err)
				if tc.reason == model.ReasonPrincipalRevoked {
					_, err := admin.Exec(ctx, "UPDATE codename.operations SET authority_ref=$3 WHERE (org_id,id)=($1,$2)",
						ref.OrganizationID, work.ID(original), newFixtureID(t))
					require(t, err)
				}
			}
			if issued != 0 {
				t.Fatal("effect ran before held resolution approval")
			}
			step := max(f.step+15+int64(3*i), clock.now.Unix()/30+1)
			child := f.approveHeldExecution(t, ctx, admin, backend, auth, scope, session, clock, app, original, resolution, token, step, approver)
			var shifts int
			require(t, admin.QueryRow(ctx, `SELECT count(*) FROM codename.approved_docker_route_shifts
WHERE (org_id,operation_id,route_id)=($1,$2,$3) AND logical_step_no=2`, ref.OrganizationID, child.Metadata.Uid, route).Scan(&shifts))
			want := 0
			if resolution == deploy.Rollback {
				want = 1
			}
			if shifts != want {
				t.Fatalf("held %s approved %d Docker route shifts, want %d", resolution, shifts, want)
			}
			require(t, dispatch(ctx, notice(model.OperationID(child.Metadata.Uid))))
			f.assertResolvedHeld(t, token, original, child, resolution, issued, appPath, healthy, placement)
			if resolution == deploy.Skip {
				require(t, dispatch(ctx, notice(model.OperationID(child.Metadata.Uid))))
			} else {
				finishFixtureRelease(t, ctx, admin, ref.OrganizationID, work.ID(child.Metadata.Uid), model.OperationSucceeded)
			}
		})
	}
}

func (f *apiFixture) createHeldParent(t *testing.T, appPath, token, placement string, revision work.ID, generation int64) model.OperationID {
	t.Helper()
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", appPath+"/releases/plan", token, map[string]any{
		"baseGeneration": generation, "placementRefs": []string{placement}, "revisionRef": revision.String(),
	}, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	var parent server.Operation
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+work.ID(plan.Metadata.Uid).String()+"/apply", token,
		map[string]string{}, applyTag(plan), 202, &parent)
	return model.OperationID(parent.Metadata.Uid)
}

func heldExecutionDispatch(worker *postgres.Store, system ports.Principal, ref model.ScopeRef,
	original model.OperationID, issued *int, assertParentClosed func(context.Context)) ports.DispatchHandler {
	return bootstrap.DeploymentDispatch(worker, system, func(ctx context.Context, notice ports.DispatchNotice) (*bootstrap.DeploymentEffect, error) {
		if notice.OperationID != original {
			assertParentClosed(ctx)
		}
		return &bootstrap.DeploymentEffect{Scope: ref, Stage: deploy.Shift, Digest: work.Digest{56},
			Evaluate: func(_ context.Context, _ ports.TenantTx, approved deploy.RatedStep) (deploy.Step, deploy.Vector, deploy.Vector, error) {
				step := approved.Step
				if notice.OperationID == original {
					step.MayLoseData = true
				}
				return step, deploy.Vector{}, deploy.Vector{}, nil
			},
		}, nil
	}, heldIssuer(func(ctx context.Context, approved bootstrap.ApprovedDeploymentStep) error {
		*issued++
		fence := approved.Reference.Fence
		return worker.Complete(ctx, fence, ports.StepReceipt{WorkDigest: fence.WorkDigest,
			Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}})
	}), nil)
}

func (f *apiFixture) approveHeldExecution(t *testing.T, ctx context.Context, admin *pgx.Conn, backend *postgres.IdentityStore, auth *identity.Service,
	scope model.TenantScope, session ports.HumanSession, clock *testClock, app work.ID, original model.OperationID,
	resolution deploy.Resolution, token string, step int64, approver *planApprover) server.Operation {
	t.Helper()
	var plan server.ChangePlan
	operationPath := "/api/v1/operations/" + work.ID(original).String()
	created := f.send(ctx, false, "POST", operationPath+"/resolve-held/plan", token,
		map[string]any{"baseGeneration": 1, "resolution": resolution, "reason": "reviewed held deployment"},
		map[string]string{"Idempotency-Key": rand.Text()})
	require(t, created.err)
	if created.status != 201 {
		t.Fatalf("held resolution plan answered HTTP %d: %s", created.status, created.body)
	}
	require(t, json.Unmarshal(created.body, &plan))
	// Approval and apply bind the plan with If-Match, so the created plan names its ETag like every plan creation.
	if plan.Status == nil || created.headers.Get("ETag") != applyTag(plan)["If-Match"] {
		t.Fatalf("held resolution plan ETag %q does not bind its digest", created.headers.Get("ETag"))
	}
	if plan.Status == nil || plan.Status.Risk != server.RiskSensitive || plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval {
		t.Fatalf("held plan did not require sensitive approval: %+v", plan.Status)
	}
	planID := model.PlanID(plan.Metadata.Uid)
	applyPath := "/api/v1/change-plans/" + work.ID(planID).String() + "/apply"
	approval := f.heldApprovalID(t, scope, planID, token)
	body := map[string]string{"approvalRef": approval.String()}
	beforeApproval := f.proveHeldResolutionApply(t, ctx, backend, auth, scope, session, clock, planID, approval, step)
	defer beforeApproval.Destroy()
	f.callHeaders(t, false, "POST", applyPath, token, body, heldProofHeaders(t, plan, beforeApproval), 403, nil)
	f.approveHeldPlan(t, auth, scope, clock, plan, approval, approver)
	f.callHeaders(t, false, "POST", applyPath, token, body, applyTag(plan), 403, nil)
	proof := f.proveHeldResolutionApply(t, ctx, backend, auth, scope, session, clock, planID, approval, clock.now.Unix()/30+1)
	defer proof.Destroy()
	headers := heldProofHeaders(t, plan, proof)
	if resolution == deploy.Rollback {
		org := scope.Ref().OrganizationID
		var blocker work.ID
		require(t, admin.QueryRow(ctx, `UPDATE codename.operations SET phase='Queued',finished_at=NULL
WHERE (org_id,subject_id,action)=($1,$2,'planAppRestart') AND phase='Succeeded' RETURNING id::text`, org, app).Scan((*stringID)(&blocker)))
		assertConflict := func(t *testing.T, blocker work.ID) {
			t.Helper()
			var conflict server.Problem
			f.callHeaders(t, false, "POST", applyPath, token, body, headers, 409, &conflict)
			if conflict.Code != "E-RES-002" || conflict.OperationRef == nil || work.ID(*conflict.OperationRef) != blocker {
				t.Fatalf("held rollback did not identify other operation %s: %+v", blocker, conflict)
			}
		}
		assertConflict(t, blocker)
		finishFixtureRelease(t, ctx, admin, org, blocker, model.OperationSucceeded)
		t.Run("AdoptedHoldStillBlocksRollback", func(t *testing.T) {
			var held bool
			require(t, admin.QueryRow(ctx, `SELECT phase='Held' AND reason='risk-escalated' FROM codename.operations
WHERE (org_id,id)=($1,$2)`, org, work.ID(original)).Scan(&held))
			if !held {
				t.Fatal("rollback parent is not held for risk escalation")
			}
			// Reopen the adopted deployment from the restart admission test.
			var adopted work.ID
			require(t, admin.QueryRow(ctx, `UPDATE codename.operations o SET phase='Held',reason='result-unknown',finished_at=NULL
WHERE (o.org_id,o.subject_id)=($1,$2) AND o.phase='PartiallyApplied'
  AND EXISTS (SELECT FROM codename.transition_adoptions a WHERE (a.org_id,a.previous_operation_id)=(o.org_id,o.id))
RETURNING o.id::text`, org, app).Scan((*stringID)(&adopted)))
			t.Cleanup(func() {
				_, err := admin.Exec(ctx, `UPDATE codename.operations SET reason=NULL,phase='PartiallyApplied',finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2)`, org, adopted)
				require(t, err)
			})
			assertConflict(t, adopted)
			requireAdoptionHold(t, ctx, admin, org, adopted)
		})
	}
	var child server.Operation
	f.callHeaders(t, false, "POST", applyPath, token, body, headers, 202, &child)
	return child
}

func (f *apiFixture) heldApprovalID(t *testing.T, scope model.TenantScope, planID model.PlanID, token string) work.ID {
	t.Helper()
	org := "/api/v1/organizations/" + scope.Ref().OrganizationID.String()
	var list server.ApprovalPage
	f.call(t, false, "GET", org+"/approvals", token, nil, 200, &list)
	for _, item := range list.Items {
		if model.PlanID(item.Spec.PlanRef) == planID {
			return work.ID(item.Metadata.Uid)
		}
	}
	t.Fatal("resolution did not create an approval")
	return work.ID{}
}

func (f *apiFixture) approveHeldPlan(t *testing.T, auth *identity.Service, scope model.TenantScope,
	clock *testClock, plan server.ChangePlan, approval work.ID, approver *planApprover) {
	t.Helper()
	org := "/api/v1/organizations/" + scope.Ref().OrganizationID.String()
	planID := model.PlanID(plan.Metadata.Uid)
	digest, err := plans.ParseIfMatch(applyTag(plan)["If-Match"])
	require(t, err)
	intent, err := plans.ApprovalIntent(scope.Ref(), []plans.ApprovalItem{{ID: approval, PlanID: planID, Digest: digest}}, false)
	require(t, err)
	headers := applyTag(plan)
	headers["Codename-Step-Up"] = approver.prove(t, auth, clock, intent)
	f.callHeaders(t, false, "POST", org+"/approvals/"+approval.String()+"/approve", approver.token,
		server.ApprovalDecision{}, headers, 200, nil)
}

func heldProofHeaders(t *testing.T, plan server.ChangePlan, proof ports.StepUpToken) map[string]string {
	t.Helper()
	headers := applyTag(plan)
	require(t, proof.Reveal(func(raw []byte) error {
		headers["Codename-Step-Up"] = strings.TrimPrefix(string(raw), "cdn_step_")
		return nil
	}))
	return headers
}

func (f *apiFixture) assertResolvedHeld(t *testing.T, token string, original model.OperationID, child server.Operation,
	resolution deploy.Resolution, issued int, appPath string, healthy work.ID, placement string) {
	t.Helper()
	var parent server.Operation
	f.call(t, false, "GET", "/api/v1/operations/"+work.ID(original).String(), token, nil, 200, &parent)
	if parent.Status == nil || parent.Status.Phase != server.OperationPhaseCancelled {
		t.Fatalf("parent did not stop at the held step: %+v", parent.Status)
	}
	if resolution == deploy.Skip {
		var applied server.Operation
		f.call(t, false, "GET", "/api/v1/operations/"+child.Metadata.Uid.String(), token, nil, 200, &applied)
		if issued != 0 || applied.Status == nil || applied.Status.Phase != server.OperationPhaseSucceeded {
			t.Fatalf("skip outcome = %+v, issued %d runtime effects", applied.Status, issued)
		}
		return
	}
	var release server.Release
	f.call(t, false, "GET", appPath+"/releases/"+child.Metadata.Uid.String(), token, nil, 200, &release)
	if issued != 1 || len(release.Spec.PlacementRefs) != 1 || release.Spec.PlacementRefs[0].String() != placement ||
		work.ID(release.Spec.RevisionRef) != healthy {
		t.Fatalf("rollback did not issue the reviewed healthy revision: %+v, issued %d", release.Spec, issued)
	}
}

func seedHeldDockerRoute(t *testing.T, ctx context.Context, admin *pgx.Conn, ref model.ScopeRef, app work.ID) work.ID {
	t.Helper()
	org := ref.OrganizationID
	edge, target, route := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	var previousEdge *string
	require(t, admin.QueryRow(ctx, `SELECT g.edge_server_id::text
FROM codename.placements p JOIN codename.placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
WHERE (p.org_id,p.application_id,p.name)=($1,$2,'default')`, org, app).Scan(&previousEdge))
	inserted, err := admin.Exec(ctx, `
WITH p AS (SELECT pl.org_id,pl.project_id,pl.environment_id,pl.application_id,pl.service_id,pl.group_id
           FROM codename.placements pl JOIN codename.placement_groups g ON (g.org_id,g.id)=(pl.org_id,pl.group_id)
           WHERE pl.org_id=$1 AND pl.application_id=$2 AND pl.name='default' AND g.runtime='docker'),
s AS (INSERT INTO codename.servers(org_id,id,name,roles,network_provider) SELECT $1,$3,'held-edge','{edge}','byo' RETURNING id),
tg AS (INSERT INTO codename.targets(org_id,id,runtime,server_id) SELECT $1,$4,'docker',id FROM s RETURNING id),
m AS (INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime) SELECT $1,p.group_id,tg.id,'docker' FROM p,tg RETURNING group_id),
g AS (UPDATE codename.placement_groups SET edge_server_id=$3 WHERE (org_id,id)=(SELECT org_id,group_id FROM p) RETURNING id),
hr AS (INSERT INTO codename.host_reservations(host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
       VALUES('held-route.example.test',$6,$1,$5,'route',1) RETURNING host)
INSERT INTO codename.routes(org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,name)
SELECT org_id,project_id,environment_id,application_id,service_id,$5,'held-route.example.test','http','edge','manual','single',group_id,'held-route' FROM p`,
		org, app, edge, target, route, ref.InstallationID)
	require(t, err)
	if inserted.RowsAffected() != 1 {
		t.Fatal("Docker route fixture was not inserted")
	}
	t.Cleanup(func() {
		_, err := admin.Exec(ctx, `
WITH reservation AS (
    DELETE FROM codename.host_reservations WHERE (org_id,route_id)=($1,$2)
), route AS (
    DELETE FROM codename.routes WHERE (org_id,id)=($1,$2)
), placement_group AS (
    UPDATE codename.placement_groups SET edge_server_id=$5 WHERE (org_id,edge_server_id)=($1,$3)
), membership AS (
    DELETE FROM codename.placement_group_targets WHERE (org_id,target_id)=($1,$4)
), target AS (
    DELETE FROM codename.targets WHERE (org_id,id)=($1,$4)
)
DELETE FROM codename.servers WHERE (org_id,id)=($1,$3)`, org, route, edge, target, previousEdge)
		require(t, err)
	})
	return route
}
