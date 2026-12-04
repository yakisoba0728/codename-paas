//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (f *apiFixture) checkReleaseProcess(t *testing.T, admin *pgx.Conn, ctx context.Context, backend *postgres.IdentityStore,
	auth *identity.Service, human model.TenantScope, session ports.HumanSession, humanToken string, clock *testClock) func(*testing.T, *planApprover) {
	t.Helper()
	ref := human.Ref()
	var app work.ID
	require(t, admin.QueryRow(ctx, `SELECT project_id::text, environment_id::text, id::text FROM codename.applications
WHERE org_id=$1 AND name='scoped-ci'`, ref.OrganizationID.String()).Scan(
		(*stringID)(&ref.ProjectID), (*stringID)(&ref.EnvironmentID), (*stringID)(&app)))
	scope, err := model.NewTenantScope(human.Subject(), work.ScopeEnvironment, ref)
	require(t, err)
	revision := seedReleaseProcess(t, ctx, admin, ref, app, session)
	var origin work.ID
	require(t, admin.QueryRow(ctx, `SELECT origin_operation_id::text FROM codename.revisions WHERE org_id=$1 AND id=$2`,
		ref.OrganizationID, revision).Scan((*stringID)(&origin)))
	finishFixtureRelease(t, ctx, admin, ref.OrganizationID, origin, model.OperationSucceeded)
	clock.now = time.Unix((f.step+12)*30, 0)
	ai := f.issueScopedToken(t, ctx, backend, auth, scope, session, identity.TokenSpec{
		Kind: identity.TokenAI, Scope: ref, Permissions: []string{"releases:write"}, Toolsets: []string{"deploy"},
		Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, f.step+12)
	defer ai.Value.Destroy()
	var aiToken string
	require(t, ai.Value.Reveal(func(raw []byte) error { aiToken = string(raw); return nil }))
	org := "/api/v1/organizations/" + ref.OrganizationID.String()
	application := org + "/projects/" + ref.ProjectID.String() + "/environments/" + ref.EnvironmentID.String() + "/applications/" + app.String()
	f.call(t, false, "GET", application+"/revisions", humanToken, nil, 200, &server.RevisionPage{})
	f.call(t, false, "GET", application+"/revisions/"+revision.String(), humanToken, nil, 200, &server.Revision{})
	f.call(t, false, "GET", application+"/revisions/"+newFixtureID(t).String(), humanToken, nil, 404, nil)
	for _, input := range []map[string]any{
		{"baseGeneration": 1, "revisionRef": newFixtureID(t).String()},
		{"baseGeneration": 1, "revisionRef": revision.String(), "placementRefs": []string{newFixtureID(t).String()}},
	} {
		f.callHeaders(t, false, "POST", application+"/releases/plan", humanToken, input,
			map[string]string{"Idempotency-Key": rand.Text()}, 422, nil)
	}
	t.Run("KubernetesDeploymentPlanNodeLabels", func(t *testing.T) {
		f.checkKubernetesDeploymentPlanLabels(t, admin, ref.OrganizationID, app, revision, application, humanToken)
	})
	f.checkRegisteredImagePlan(t, admin, ref, app, application, humanToken)
	f.checkObservedGitPlan(t, admin, ref, app, revision, application, humanToken)
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", application+"/releases/plan", aiToken,
		map[string]any{"baseGeneration": 1, "revisionRef": revision.String()}, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	if plan.Status == nil || plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval {
		t.Fatal("protected deployment was not waiting for approval")
	}
	planID := model.PlanID(plan.Metadata.Uid)
	planPath := "/api/v1/change-plans/" + work.ID(planID).String()
	f.call(t, false, "GET", planPath, aiToken, nil, 200, &server.ChangePlan{})
	headers := map[string]string{"If-Match": plans.ETag(work.Digest{1}), "Idempotency-Key": rand.Text()}
	f.callHeaders(t, false, "POST", planPath+"/apply", aiToken, map[string]string{}, headers, 412, nil)
	digest, err := plans.ParseIfMatch(`"` + string(plan.Status.Digest) + `"`)
	require(t, err)
	headers["If-Match"] = plans.ETag(digest)
	f.callHeaders(t, false, "POST", planPath+"/apply", aiToken, map[string]string{}, headers, 403, nil)

	var page server.ApprovalPage
	f.call(t, false, "GET", org+"/approvals", humanToken, nil, 200, &page)
	var approval work.ID
	for _, item := range page.Items {
		if model.PlanID(item.Spec.PlanRef) == planID {
			approval = work.ID(item.Metadata.Uid)
			break
		}
	}
	if approval == (work.ID{}) {
		t.Fatal("deployment approval was not listed")
	}
	intent, err := plans.ApprovalBatchIntent(ref, []plans.ApprovalItem{{ID: approval, PlanID: planID, Digest: digest}})
	require(t, err)
	clock.now = time.Unix((f.step+13)*30, 0)
	proof := f.proveIntent(t, ctx, auth, session, intent, f.step+13)
	defer proof.Destroy()
	approvalHeaders := map[string]string{"Idempotency-Key": rand.Text()}
	require(t, proof.Reveal(func(raw []byte) error {
		approvalHeaders["Codename-Step-Up"] = strings.TrimPrefix(string(raw), "cdn_step_")
		return nil
	}))
	batchPath := "/api/v1/approvals/batch/approve"
	item := server.ApprovalBatchItem{ApprovalId: server.UID(approval), PlanDigest: plan.Status.Digest}
	batch := server.ApproveApprovalBatchInput{Items: []server.ApprovalBatchItem{item}}
	stale := item
	stale.PlanDigest = "sha256:" + (work.Digest{99}).String()
	f.callHeaders(t, false, "POST", batchPath, humanToken,
		server.ApproveApprovalBatchInput{Items: []server.ApprovalBatchItem{item, stale}}, approvalHeaders, 412, nil)
	var decisions server.ApproveApprovalBatchResult
	for range 2 {
		f.callHeaders(t, false, "POST", batchPath, humanToken, batch, approvalHeaders, 200, &decisions)
		if len(decisions.Items) != 1 || decisions.Items[0].Metadata.Uid != server.UID(approval) ||
			decisions.Items[0].Status == nil || decisions.Items[0].Status.Phase != "Approved" {
			t.Fatalf("batch did not return the approved item: %+v", decisions)
		}
	}
	apply := map[string]string{"approvalRef": approval.String()}
	var first, replay server.Operation
	f.callHeaders(t, false, "POST", planPath+"/apply", aiToken, apply, headers, 202, &first)
	f.callHeaders(t, false, "POST", planPath+"/apply", aiToken, apply, headers, 202, &replay)
	if first.Metadata.Uid != replay.Metadata.Uid {
		t.Fatal("conditional apply replay changed the operation")
	}
	var release server.Release
	f.call(t, false, "GET", application+"/releases/"+work.ID(first.Metadata.Uid).String(), humanToken, nil, 200, &release)
	f.call(t, false, "GET", application+"/releases/"+newFixtureID(t).String(), humanToken, nil, 404, nil)
	if work.ID(release.Spec.RevisionRef) != revision || len(release.Spec.PlacementRefs) != 2 {
		t.Fatal("queued release did not preserve the common revision and both placements")
	}
	f.call(t, false, "GET", application+"/releases", humanToken, nil, 200, &server.ReleasePage{})
	f.checkMixedProjection(t, admin, ref, app, revision, work.ID(first.Metadata.Uid), application, humanToken)
	f.checkReleaseRollback(t, admin, ref, app, revision, application, humanToken)
	f.checkPersistedHeldResolution(t, admin, ctx, backend, auth, scope, session, clock, app, revision, application, humanToken)
	f.checkRestartPlanAPI(t, admin, ref, app, origin, application, aiToken)
	if os.Getenv("CODENAME_PERF_ROLLBACK") == "1" {
		f.measureRollbackAcceptance(t, admin, ref, app, revision, application, humanToken)
	}
	t.Log("HTTP process: deployment plan, If-Match, human approval, apply replay, mixed release history and placement rollback verified")
	return func(t *testing.T, approver *planApprover) {
		f.checkHeldExecution(t, admin, ctx, backend, auth, scope, session, clock, app, revision, application, humanToken, approver)
	}
}

func (f *apiFixture) checkRegisteredImagePlan(t *testing.T, admin *pgx.Conn, ref model.ScopeRef, app work.ID, path, token string) {
	t.Helper()
	var registry pgtype.UUID
	var image []byte
	require(t, admin.QueryRow(f.ctx, `SELECT a.registry_id,a.digest FROM codename.artifact_submissions a
WHERE a.org_id=$1 AND a.application_id=$2`, ref.OrganizationID.String(), app.String()).Scan(&registry, &image))
	_, err := admin.Exec(f.ctx, `UPDATE codename.applications SET registry_id=$1,spec_digest=$2 WHERE org_id=$3 AND id=$4`,
		registry, image, ref.OrganizationID.String(), app.String())
	require(t, err)
	for _, fixture := range []struct {
		registry work.ID
		status   int
	}{{registry.Bytes, 201}, {newFixtureID(t), 422}} {
		f.callHeaders(t, false, "POST", path+"/releases/plan", token, map[string]any{
			"baseGeneration": 1, "oci": map[string]string{"registryRef": fixture.registry.String(), "digest": "sha256:" + work.Digest(image).String()},
		}, map[string]string{"Idempotency-Key": rand.Text()}, fixture.status, nil)
	}
}

func (f *apiFixture) checkRestartPlanAPI(t *testing.T, admin *pgx.Conn, ref model.ScopeRef, app, blocker work.ID, path, token string) {
	t.Helper()
	var placement, target, service pgtype.UUID
	var generation int64
	require(t, admin.QueryRow(f.ctx, `SELECT p.id, t.target_id, p.service_id, app.generation FROM codename.placements p
JOIN codename.applications app ON (app.org_id,app.id)=(p.org_id,p.application_id)
JOIN codename.placement_group_targets t ON (t.org_id,t.group_id)=(p.org_id,p.group_id)
WHERE p.org_id=$1 AND p.application_id=$2 AND t.runtime='docker'`,
		ref.OrganizationID.String(), app.String()).Scan(&placement, &target, &service, &generation))
	_, err := admin.Exec(f.ctx, `UPDATE codename.targets SET capabilities='{"rollout.restart":true}'
WHERE org_id=$1 AND id=$2`, ref.OrganizationID.String(), target)
	require(t, err)
	_, err = admin.Exec(f.ctx, `UPDATE codename.release_target_states SET phase='Ready'
WHERE org_id=$1 AND placement_id=$2 AND target_id=$3 AND serving_revision_id IS NOT NULL`, ref.OrganizationID.String(), placement, target)
	require(t, err)
	_, err = admin.Exec(f.ctx, `UPDATE codename.services SET availability='replicated' WHERE org_id=$1 AND id=$2`,
		ref.OrganizationID.String(), service)
	require(t, err)
	input := map[string]any{"baseGeneration": generation, "placementRef": work.ID(placement.Bytes).String()}
	newPlan := func() server.ChangePlan {
		var plan server.ChangePlan
		f.callHeaders(t, false, "POST", path+"/restart/plan", token, input, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
		return plan
	}
	rolling := newPlan()
	if rolling.Status == nil || rolling.Status.Risk != "safe" || rolling.Status.Phase != "Ready" {
		t.Fatalf("rolling restart plan = %+v", rolling.Status)
	}
	applyPath := "/api/v1/change-plans/" + work.ID(rolling.Metadata.Uid).String() + "/apply"
	_, err = admin.Exec(f.ctx, `UPDATE codename.operations SET phase='Succeeded', reason=NULL, finished_at=clock_timestamp()
WHERE org_id=$1 AND subject_id=$2 AND finished_at IS NULL AND action IN ('planAppDeploy','planReleaseRollback','planAppScale')`,
		ref.OrganizationID.String(), app.String())
	require(t, err)
	_, err = admin.Exec(f.ctx, `UPDATE codename.change_plans SET typed_input=jsonb_build_object('placementRefs',jsonb_build_array(p.id))
FROM codename.operations o JOIN codename.placements p ON (p.org_id,p.application_id)=(o.org_id,o.subject_id)
WHERE (change_plans.org_id,change_plans.id)=(o.org_id,o.plan_id) AND (o.org_id,o.id)=($1,$2) AND p.name='k3s'`,
		ref.OrganizationID, blocker)
	require(t, err)
	_, err = admin.Exec(f.ctx, `UPDATE codename.operations SET phase='Queued',finished_at=NULL WHERE (org_id,id)=($1,$2)`, ref.OrganizationID, blocker)
	require(t, err)
	var conflict server.Problem
	f.callHeaders(t, false, "POST", applyPath, token, map[string]string{}, applyTag(rolling), 409, &conflict)
	if conflict.Code != "E-RES-002" || conflict.OperationRef == nil || work.ID(*conflict.OperationRef) != blocker {
		t.Fatalf("Docker restart did not identify the Kubernetes deployment %s: %+v", blocker, conflict)
	}
	seedAdoptedTransition(t, f.ctx, admin, ref.OrganizationID, blocker, newFixtureID(t), 2, true)
	var accepted server.Operation
	f.callHeaders(t, false, "POST", applyPath, token, map[string]string{}, applyTag(rolling), 202, &accepted)
	requireAdoptionHold(t, f.ctx, admin, ref.OrganizationID, blocker)
	_, err = admin.Exec(f.ctx, `UPDATE codename.operations SET phase='PartiallyApplied',reason=NULL,finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2)`, ref.OrganizationID, blocker)
	require(t, err)
	var ordinal int64
	var releaseCreated, approvalBound bool
	require(t, admin.QueryRow(f.ctx, `SELECT issued_restart_ordinal,
    EXISTS (SELECT FROM codename.releases r WHERE r.org_id=p.org_id AND r.id=$3),
    EXISTS (SELECT FROM codename.approved_restart_steps approval
        JOIN codename.operations op ON (op.org_id,op.plan_id,op.plan_digest)=(approval.org_id,approval.plan_id,approval.plan_digest)
        WHERE op.id=$3 AND approval.placement_id=p.id AND approval.target_id=$4 AND approval.step_no=0
          AND approval.issued_ordinal=p.issued_restart_ordinal AND approval.previous_ordinal=0 AND NOT approval.interrupts)
FROM codename.placements p WHERE p.org_id=$1 AND p.id=$2`, ref.OrganizationID.String(), placement,
		accepted.Metadata.Uid.String(), target).Scan(&ordinal, &releaseCreated, &approvalBound))
	if ordinal != 1 || releaseCreated || !approvalBound {
		t.Fatalf("restart acceptance = ordinal %d, release %t, signer evidence %t", ordinal, releaseCreated, approvalBound)
	}
	_, err = admin.Exec(f.ctx, `UPDATE codename.services SET availability='singleton' WHERE org_id=$1 AND id=$2`,
		ref.OrganizationID.String(), service)
	require(t, err)
	plan := newPlan()
	if plan.Status == nil || plan.Status.Risk != "change" || plan.Status.Phase != "AwaitingApproval" {
		t.Fatalf("interrupted restart plan = %+v", plan.Status)
	}
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+work.ID(plan.Metadata.Uid).String()+"/apply", token, map[string]string{},
		map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}, 403, nil)
	finishFixtureRelease(t, f.ctx, admin, ref.OrganizationID, work.ID(accepted.Metadata.Uid), model.OperationSucceeded)
	t.Log("REST restart: rolling plan safe, singleton plan requires approval, unapproved apply rejected")
}

func (f *apiFixture) checkMixedProjection(t *testing.T, admin *pgx.Conn, ref model.ScopeRef, app, revision, operation work.ID, application, bearer string) {
	t.Helper()
	store, err := postgres.OpenWorker(f.ctx, f.workerDSN, ref.InstallationID, 3, postgres.DefaultLeaseTTL)
	require(t, err)
	defer store.Close()
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, ref)
	require(t, err)
	targets, err := admin.Query(f.ctx, `SELECT p.id::text, g.runtime::text, t.id::text, a.id::text, t.server_id
FROM codename.placements p JOIN codename.placement_groups g ON p.org_id=g.org_id AND p.group_id=g.id
JOIN codename.placement_group_targets m ON g.org_id=m.org_id AND g.id=m.group_id
JOIN codename.targets t ON m.org_id=t.org_id AND m.target_id=t.id
JOIN codename.agents a ON t.org_id=a.org_id AND t.id=a.target_id
WHERE p.org_id=$1 AND p.application_id=$2 ORDER BY g.runtime`, ref.OrganizationID.String(), app.String())
	require(t, err)
	defer targets.Close()
	plan := releases.Plan{OperationID: operation, Generation: 2, Fence: 2}
	for targets.Next() {
		var placement, id, agent work.ID
		var kind string
		var host pgtype.UUID
		require(t, targets.Scan((*stringID)(&placement), &kind, (*stringID)(&id), (*stringID)(&agent), &host))
		runtime := work.RuntimeDocker
		if kind == "kubernetes" {
			runtime = work.RuntimeKubernetes
		}
		plan.Deployments = append(plan.Deployments, releases.Deployment{PlacementID: placement,
			Revision: releases.Revision{ID: revision, Digest: work.Digest{1}}, Targets: []releases.Target{{
				Ref: work.TargetRef{Kind: runtime, TargetID: id, AgentID: agent}, ResourceID: newFixtureID(t), HostID: host.Bytes,
			}},
		})
	}
	require(t, targets.Err())
	require(t, store.UpdateRollout(f.ctx, scope, app, func(state *releases.State) error { return state.Start(plan) }))
	for i := range 5 {
		var command releases.Command
		require(t, store.UpdateRollout(f.ctx, scope, app, func(state *releases.State) error {
			var err error
			command, _, err = state.Next(operation)
			return err
		}))
		effect := releases.Succeeded
		if i == 4 {
			effect = releases.Failed
		}
		require(t, store.UpdateRollout(f.ctx, scope, app, func(state *releases.State) error {
			return state.Record(releases.Result{Token: command.Token, Effect: effect, ObservedAt: time.Now()})
		}))
	}
	var observed server.Release
	f.call(t, false, "GET", application+"/releases/"+operation.String(), bearer, nil, 200, &observed)
	if observed.Status == nil || observed.Status.Phase != server.ReleaseStatusPhaseMixed ||
		observed.Status.Targets == nil || len(*observed.Status.Targets) != 2 {
		t.Fatal("mixed release did not expose both observed target outcomes")
	}
	finishFixtureRelease(t, f.ctx, admin, ref.OrganizationID, operation, model.OperationPartiallyApplied)
}

func (f *apiFixture) checkReleaseRollback(t *testing.T, admin *pgx.Conn, ref model.ScopeRef, app, revision work.ID, application, token string) {
	t.Helper()
	query := `INSERT INTO codename.release_placement_states (org_id,project_id,environment_id,application_id,placement_id,last_healthy_revision_id)
SELECT org_id,project_id,environment_id,application_id,id,$3 FROM codename.placements
WHERE org_id=$1 AND application_id=$2 AND name='default'
ON CONFLICT (org_id,placement_id) DO UPDATE SET last_healthy_revision_id=EXCLUDED.last_healthy_revision_id
RETURNING placement_id::text`
	var placement work.ID
	require(t, admin.QueryRow(f.ctx, query, ref.OrganizationID.String(), app.String(), revision.String()).Scan((*stringID)(&placement)))
	path := application + "/releases/rollback/plan"
	input := map[string]any{"baseGeneration": 2, "placementRef": newFixtureID(t).String()}
	f.callHeaders(t, false, "POST", path, token, input, map[string]string{"Idempotency-Key": rand.Text()}, 404, nil)
	input["placementRef"] = placement.String()
	input["revisionRef"] = newFixtureID(t).String()
	f.callHeaders(t, false, "POST", path, token, input, map[string]string{"Idempotency-Key": rand.Text()}, 422, nil)
	delete(input, "revisionRef")
	f.applyReleaseRollback(t, admin, path, input, token, application, revision, placement)
}

func (f *apiFixture) applyReleaseRollback(t *testing.T, admin *pgx.Conn, path string, input map[string]any, token, application string, revision, placement work.ID) time.Duration {
	t.Helper()
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, token, input, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	var op server.Operation
	planPath := "/api/v1/change-plans/" + work.ID(plan.Metadata.Uid).String()
	f.callHeaders(t, false, "POST", planPath+"/apply", token, map[string]string{}, map[string]string{
		"Idempotency-Key": rand.Text(), "If-Match": `"` + string(plan.Status.Digest) + `"`,
	}, 202, &op)
	accepted := time.Now()
	var release server.Release
	f.call(t, false, "GET", application+"/releases/"+work.ID(op.Metadata.Uid).String(), token, nil, 200, &release)
	if work.ID(release.Spec.RevisionRef) != revision || len(release.Spec.PlacementRefs) != 1 || work.ID(release.Spec.PlacementRefs[0]) != placement {
		t.Fatal("rollback did not select the last healthy revision for the requested placement")
	}
	readback := time.Since(accepted)
	finishFixtureRelease(t, f.ctx, admin, f.org, work.ID(op.Metadata.Uid), model.OperationSucceeded)
	return readback
}

func finishFixtureRelease(t *testing.T, ctx context.Context, admin *pgx.Conn, org, operation work.ID, phase model.OperationPhase) {
	t.Helper()
	_, err := admin.Exec(ctx, `UPDATE codename.operations SET phase=$3, finished_at=clock_timestamp()
WHERE org_id=$1 AND id=$2`, org.String(), operation.String(), string(phase))
	require(t, err)
}

// measureRollbackAcceptance times the product HTTP plan, apply and readback.
// It reports acceptance latency separately from runtime convergence.
func (f *apiFixture) measureRollbackAcceptance(t *testing.T, admin *pgx.Conn, ref model.ScopeRef, app, revision work.ID, application, token string) {
	t.Helper()
	var placement work.ID
	require(t, admin.QueryRow(f.ctx, "SELECT id::text FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='default'",
		ref.OrganizationID.String(), app.String()).Scan((*stringID)(&placement)))
	samples := make([]time.Duration, 0, 10)
	readback := make([]time.Duration, 0, 10)
	for range 10 {
		var generation int64
		require(t, admin.QueryRow(f.ctx, "SELECT generation FROM codename.applications WHERE org_id=$1 AND id=$2",
			ref.OrganizationID.String(), app.String()).Scan(&generation))
		start := time.Now()
		readback = append(readback, f.applyReleaseRollback(t, admin, application+"/releases/rollback/plan", map[string]any{
			"baseGeneration": generation, "placementRef": placement.String(),
		}, token, application, revision, placement))
		samples = append(samples, time.Since(start))
	}
	t.Logf("PERF_ROLLBACK_ACCEPTANCE samples=%v accepted_to_readback=%v", samples, readback)
	slices.Sort(samples)
	t.Logf("PERF_ROLLBACK_ACCEPTANCE n=%d p95=%s", len(samples), samples[(len(samples)*95+99)/100-1])
}

func (f *apiFixture) checkKubernetesDeploymentPlanLabels(t *testing.T, admin *pgx.Conn, org, app, revision work.ID, application, bearer string) {
	t.Helper()
	var placement work.ID
	require(t, admin.QueryRow(f.ctx, `SELECT id::text FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='k3s'`,
		org.String(), app.String()).Scan((*stringID)(&placement)))
	_, err := admin.Exec(f.ctx, `UPDATE codename.kubernetes_node_inventory i
		SET nodes=jsonb_set(nodes,'{0,Unschedulable}','true')
		FROM codename.placement_group_targets m JOIN codename.placements p ON p.org_id=m.org_id AND p.group_id=m.group_id
		WHERE (i.org_id,i.target_id)=(m.org_id,m.target_id) AND p.org_id=$1 AND p.id=$2`, org.String(), placement.String())
	require(t, err)
	defer func() {
		_, err := admin.Exec(f.ctx, `UPDATE codename.kubernetes_node_inventory i
			SET nodes=nodes #- '{0,Unschedulable}'
			FROM codename.placement_group_targets m JOIN codename.placements p ON p.org_id=m.org_id AND p.group_id=m.group_id
			WHERE (i.org_id,i.target_id)=(m.org_id,m.target_id) AND p.org_id=$1 AND p.id=$2`, org.String(), placement.String())
		require(t, err)
	}()
	var current, frozen []byte
	require(t, admin.QueryRow(f.ctx, `SELECT a.spec, r.immutable_spec FROM codename.applications a
		JOIN codename.revisions r ON (r.org_id, r.application_id) = (a.org_id, a.id) WHERE a.org_id=$1 AND a.id=$2 AND r.id=$3`,
		org.String(), app.String(), revision.String()).Scan(&current, &frozen))
	specs := func(application, revised []byte) {
		_, err := admin.Exec(f.ctx, `UPDATE codename.applications SET spec=$3 WHERE org_id=$1 AND id=$2`, org.String(), app.String(), application)
		require(t, err)
		_, err = admin.Exec(f.ctx, `UPDATE codename.revisions SET immutable_spec=$3 WHERE org_id=$1 AND id=$2`, org.String(), revision.String(), revised)
		require(t, err)
	}
	defer specs(current, frozen)
	placed := func(labels string) []byte {
		if labels == "" {
			return []byte(`{}`)
		}
		return []byte(`{"placements":[{"name":"k3s","scheduling":{"require":` + labels + `}}]}`)
	}
	// The plan checks the labels of the revision it deploys, which the connector
	// signs, not those of the application's current specification.
	for _, tc := range []struct {
		name, revised, current string
		code                   errcode.Code
	}{
		{"changed_label_matches_no_node", `{"zone":"west"}`, `{"zone":"east"}`, errcode.RUN002},
		{"added_label_matches_no_node", `{"zone":"east","tier":"edge"}`, `{"zone":"east"}`, errcode.RUN002},
		{"unsupported_stored_operator", `{"zone":{"operator":"In","values":["east"]}}`, `{"zone":"east"}`, errcode.RUN001},
		{"changed_label_matches_cordoned_node", `{"zone":"east"}`, `{"zone":"west"}`, ""},
		{"unlabelled_previous_revision", "", `{"zone":"west"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			specs(placed(tc.current), placed(tc.revised))
			input := map[string]any{"baseGeneration": 1, "revisionRef": revision, "placementRefs": []work.ID{placement}}
			headers := map[string]string{"Idempotency-Key": rand.Text()}
			if tc.code == "" {
				f.callHeaders(t, false, "POST", application+"/releases/plan", bearer, input, headers, 201, &server.ChangePlan{})
				return
			}
			var problem errcode.Problem
			f.callHeaders(t, false, "POST", application+"/releases/plan", bearer, input, headers, 422, &problem)
			if problem.Code != tc.code {
				t.Fatalf("error code = %s, want %s", problem.Code, tc.code)
			}
		})
	}
}

func seedReleaseProcess(t *testing.T, ctx context.Context, admin *pgx.Conn, ref model.ScopeRef, app work.ID, session ports.HumanSession) work.ID {
	t.Helper()
	org, project, env, application := ref.OrganizationID.String(), ref.ProjectID.String(), ref.EnvironmentID.String(), app.String()
	plan, operation, revision := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t)
	registry, artifact, service := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String()
	host, target, group, placement := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String()
	cluster, kTarget, kGroup, kPlacement := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String()
	kAgent := newFixtureID(t).String()
	actor := work.ID(session.Subject).String()
	for _, item := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO codename.change_plans (org_id,project_id,environment_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,$4,$5,'human','planAppDeploy','Application',$6,sha256('origin'),sha256('origin'),sha256('origin'),'{}','[]',1,1,1,'change','rolling',1,'Applied', now()+interval '1 hour')`, []any{org, project, env, plan, actor, application}},
		{`INSERT INTO codename.operations (org_id,project_id,environment_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase)
VALUES ($1,$2,$3,$4,$5,sha256('origin'),$6,'Application',$7,'planAppDeploy','environment','managed',$6,1,1,'Queued')`, []any{org, project, env, operation, plan, actor, application}},
		{`INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,principal_user_id,principal_session_id)
VALUES ($1,$2,1,$3,$4,sha256('origin'),'managed',$4,$5)`, []any{org, operation, application, actor, session.ID.String()}},
		{"INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository) VALUES ($1,$2,'rest-deploy','https://registry.example.test','demo')", []any{org, registry}},
		{"INSERT INTO codename.artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms) VALUES ($1,$2,$3,$4,$5,$6,sha256('revision'),ARRAY['linux/amd64'])", []any{org, project, env, application, artifact, registry}},
		{"INSERT INTO codename.revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id) VALUES ($1,$2,$3,$4,$5,sha256('revision'),'{}',$6,$7)", []any{org, project, env, application, revision.String(), operation, plan}},
		{"INSERT INTO codename.revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id) VALUES ($1,$2,$3,$4,$5,$6)", []any{org, project, env, application, revision.String(), artifact}},
		{"INSERT INTO codename.services (org_id,project_id,environment_id,application_id,id,name,availability,spec) VALUES ($1,$2,$3,$4,$5,'deploy-web','replicated','{}')", []any{org, project, env, application, service}},
		{"INSERT INTO codename.servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'rest-deploy','{workload}','byo')", []any{org, host}},
		{"INSERT INTO codename.targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)", []any{org, target, host}},
		{`INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,'{workload}',sha256('agent-fingerprint'),sha256('agent-public-key'),1,1,now())`, []any{org, newFixtureID(t).String(), target}},
		{"INSERT INTO codename.placement_groups (org_id,id,name,runtime) VALUES ($1,$2,'rest-deploy','docker')", []any{org, group}},
		{"INSERT INTO codename.placement_group_grants (org_id,project_id,environment_id,group_id) VALUES ($1,$2,$3,$4)", []any{org, project, env, group}},
		{"INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'docker')", []any{org, group, target}},
		{"INSERT INTO codename.placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas) VALUES ($1,$2,$3,$4,$5,$6,$7,'default',1)", []any{org, project, env, application, placement, service, group}},
		{"INSERT INTO codename.clusters (org_id,id,name,distribution) VALUES ($1,$2,'rest-deploy-k','k3s')", []any{org, cluster}},
		{"INSERT INTO codename.targets (org_id,id,runtime,cluster_id) VALUES ($1,$2,'kubernetes',$3)", []any{org, kTarget, cluster}},
		{`INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,'{cluster-connector}',sha256('k-agent-fingerprint'),sha256('k-agent-public-key'),1,1,now())`, []any{org, kAgent, kTarget}},
		{`INSERT INTO codename.agent_certificates(org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at)
VALUES($1,$2,'k-cert'::bytea,1,1,'k-chain'::bytea,now()-interval '1 min',now()+interval '1 hour')`, []any{org, kAgent}},
		{`INSERT INTO codename.kubernetes_node_inventory(org_id,target_id,agent_id,enrollment_generation,trust_generation,certificate_serial,generation,observed_at,nodes,signed_report)
VALUES($1,$2,$3,1,1,'k-cert'::bytea,1,now(),'[{"Name":"k-node","Ready":true,"Labels":{"zone":"east"}}]','report'::bytea)`, []any{org, kTarget, kAgent}},
		{"INSERT INTO codename.placement_groups (org_id,id,name,runtime) VALUES ($1,$2,'rest-deploy-k','kubernetes')", []any{org, kGroup}},
		{"INSERT INTO codename.placement_group_grants (org_id,project_id,environment_id,group_id) VALUES ($1,$2,$3,$4)", []any{org, project, env, kGroup}},
		{"INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'kubernetes')", []any{org, kGroup, kTarget}},
		{"INSERT INTO codename.placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas) VALUES ($1,$2,$3,$4,$5,$6,$7,'k3s',1)", []any{org, project, env, application, kPlacement, service, kGroup}},
	} {
		_, err := admin.Exec(ctx, item.query, item.args...)
		require(t, err)
	}
	return revision
}
