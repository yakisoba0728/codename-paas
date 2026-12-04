//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (h *hierarchyFixture) liveScaleAcceptance(t *testing.T) {
	placement, revision, base := h.seedLiveScale(t)
	var incident work.ID
	require(t, h.admin.QueryRow(h.ctx, `SELECT origin_operation_id::text FROM codename.revisions WHERE (org_id,id)=($1,$2)`,
		h.orgID(), revision).Scan((*stringID)(&incident)))
	seedAdoptedTransition(t, h.ctx, h.admin, h.orgID(), incident, newFixtureID(t), 2, true)
	t.Cleanup(func() {
		_, err := h.admin.Exec(h.ctx, `UPDATE codename.operations SET phase='PartiallyApplied',reason=NULL,finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2) AND phase='Held'`, h.orgID(), incident)
		require(t, err)
	})
	request := server.ScalePlan{BaseGeneration: base, PlacementRef: server.UID(placement), Replicas: 2}
	scale := h.plan(t, h.application+"/scale/plan", h.token, request, 201)
	if len(scale.Status.Diff) == 0 || scale.Status.Diff[0].Before == nil || scale.Status.Diff[0].After == nil ||
		scale.Status.Diff[0].Before.Text != "1" || scale.Status.Diff[0].After.Text != "2" {
		t.Fatalf("승인된 스케일 차이가 없습니다: %+v", scale.Status.Diff)
	}
	operation := h.apply(t, scale, h.token, "", nil, 202)
	requireAdoptionHold(t, h.ctx, h.admin, h.orgID(), incident)
	if operation.Status == nil || operation.Status.Phase != "Queued" || operation.Status.ReleaseRef == nil {
		t.Fatalf("스케일 릴리스가 큐에 접수되지 않았습니다: %+v", operation.Status)
	}
	var desired int
	var queued bool
	var selectedRevision work.ID
	require(t, h.admin.QueryRow(h.ctx, `
SELECT p.desired_replicas, r.revision_id::text, EXISTS (
  SELECT FROM codename.outbox b WHERE b.org_id = o.org_id AND b.operation_id = o.id AND b.event_kind = 'operation.step'
)
FROM codename.operations o
JOIN codename.releases r ON r.org_id = o.org_id AND r.id = o.release_id
JOIN codename.release_placements rp ON rp.org_id = o.org_id AND rp.release_id = r.id
JOIN codename.placements p ON p.org_id = rp.org_id AND p.id = rp.placement_id
WHERE o.org_id = $1 AND o.id = $2 AND p.id = $3`, h.orgID(), work.ID(operation.Metadata.Uid), placement).
		Scan(&desired, (*stringID)(&selectedRevision), &queued))
	if desired != 2 || selectedRevision != revision || !queued {
		t.Fatal("스케일이 기존 리비전, 배치 및 outbox에 결속되지 않았습니다")
	}
	id := work.ID(operation.Metadata.Uid)
	target := h.checkScaleDelivery(t, model.OperationID(id), placement)
	h.checkScaleProjection(t, releases.Plan{
		OperationID: id, Generation: work.Generation(base + 1), Fence: 1,
		Deployments: []releases.Deployment{{
			PlacementID: placement, Revision: releases.Revision{ID: revision, Digest: work.Digest{1}},
			Targets: []releases.Target{target},
		}},
	})
}

func (h *hierarchyFixture) seedLiveScale(t *testing.T) (placement, revision work.ID, base int64) {
	t.Helper()
	// Restore the isolated fixture after the archive assertion. The test never
	// does this through an administrative endpoint.
	require(t, h.admin.QueryRow(h.ctx,
		"UPDATE codename.applications SET archived_at=NULL WHERE org_id=$1 AND id=$2 RETURNING generation",
		h.orgID(), h.app).Scan(&base))
	require(t, h.admin.QueryRow(h.ctx, "SELECT id::text FROM codename.revisions WHERE org_id=$1 AND application_id=$2",
		h.orgID(), h.app).Scan((*stringID)(&revision)))
	require(t, h.admin.QueryRow(h.ctx,
		"SELECT id::text FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='k3s'",
		h.orgID(), h.app).Scan((*stringID)(&placement)))
	release := newFixtureID(t)
	_, err := h.admin.Exec(h.ctx, `INSERT INTO codename.releases
(org_id, project_id, environment_id, application_id, id, revision_id, active_revision_id, generation, observed_generation, phase)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7::bigint,$7::bigint,'Ready')`, h.orgID(), h.ref.ProjectID, h.ref.EnvironmentID, h.app, release, revision, base)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `INSERT INTO codename.release_placement_states
(org_id,project_id,environment_id,application_id,placement_id,active_revision_id,last_healthy_revision_id)
VALUES ($1,$2,$3,$4,$5,$6,$6)`, h.orgID(), h.ref.ProjectID, h.ref.EnvironmentID, h.app, placement, revision)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `UPDATE codename.applications a SET spec = jsonb_set(a.spec, '{placements}',
    a.spec->'placements' || jsonb_build_object('name', p.name::text, 'service', 'deploy-web', 'groupRef', p.group_id,
       'replicas', 1, 'scheduling', '{"require":{"zone":"east"}}'::jsonb))
FROM codename.placements p WHERE a.org_id = $1 AND a.id = $2 AND p.org_id = a.org_id AND p.id = $3`, h.orgID(), h.app, placement)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `UPDATE codename.kubernetes_node_inventory i
		SET observed_at=now(), nodes=jsonb_set(nodes,'{0,Unschedulable}','true')
		FROM codename.placement_group_targets m JOIN codename.placements p ON p.org_id=m.org_id AND p.group_id=m.group_id
		WHERE (i.org_id,i.target_id)=(m.org_id,m.target_id) AND p.org_id=$1 AND p.id=$2`, h.orgID(), placement)
	require(t, err)
	return placement, revision, base
}

func (h *hierarchyFixture) checkScaleDelivery(t *testing.T, operation model.OperationID, placement work.ID) releases.Target {
	t.Helper()
	h.migrateScaleQueue(t)
	var review []struct{ Review deploy.Review }
	var payload []byte
	var target, agent work.ID
	var host pgtype.UUID
	require(t, h.admin.QueryRow(h.ctx, `SELECT p.sanitized_diff FROM codename.operations o
JOIN codename.change_plans p ON p.org_id=o.org_id AND p.id=o.plan_id WHERE o.org_id=$1 AND o.id=$2`,
		h.orgID(), work.ID(operation)).Scan(&payload))
	require(t, json.Unmarshal(payload, &review))
	require(t, h.admin.QueryRow(h.ctx, `SELECT a.target_id::text, a.id::text, target.server_id FROM codename.placements p
JOIN codename.placement_group_targets t ON t.org_id=p.org_id AND t.group_id=p.group_id
JOIN codename.agents a ON a.org_id=t.org_id AND a.target_id=t.target_id
JOIN codename.targets target ON target.org_id=t.org_id AND target.id=t.target_id WHERE p.org_id=$1 AND p.id=$2`,
		h.orgID(), placement).Scan((*stringID)(&target), (*stringID)(&agent), &host))
	resolved := review[0].Review
	result := make(chan ports.ApprovedStepRef, 1)
	principal := model.SubjectID(newFixtureID(t))
	ctx, cancel := context.WithTimeout(h.ctx, 12*time.Second)
	defer cancel()
	done := make(chan error, 1)
	config := bootstrap.WorkerConfig{
		DatabaseDSN: h.workerDSN, Installation: h.ref.InstallationID, Principal: principal,
		LeaseTTL: 15 * time.Second, ScanInterval: 100 * time.Millisecond,
		Signer: cpipc.Endpoint{Path: filepath.Join(t.TempDir(), "fixture-sign.sock"), PeerUID: uint32(os.Geteuid()) + 1},
	}
	go func() {
		done <- bootstrap.RunWorker(ctx, config, scaleDeliveryFixture(h.ref, operation, target, agent, resolved, result))
	}()
	select {
	case ref := <-result:
		if ref.Key.OperationID != operation || ref.Key.OrganizationID != h.orgID() || ref.Fence.Token == 0 {
			t.Fatalf("승인된 River 단계 참조 불일치: %+v", ref)
		}
		cancel()
		require(t, <-done)
	case err := <-done:
		t.Fatalf("워커가 스케일 단계를 받기 전에 종료했습니다: %v", err)
	case <-ctx.Done():
		err := <-done
		var phase, reason, delivery string
		require(t, h.admin.QueryRow(h.ctx, `
SELECT o.phase::text, coalesce(o.reason, ''), coalesce((SELECT string_agg(array_to_string(j.errors, ','), ';')
  FROM codename_queue.river_job j WHERE j.args->>'operation_id' = o.id::text), '')
FROM codename.operations o WHERE o.org_id=$1 AND o.id=$2`, h.orgID(), work.ID(operation)).Scan(&phase, &reason, &delivery))
		t.Fatalf("River에서 승인된 스케일 단계를 받지 못했습니다: phase=%s, reason=%s, job=%s, worker=%v", phase, reason, delivery, err)
	}
	return releases.Target{
		Ref:        work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: target, AgentID: agent},
		ResourceID: newFixtureID(t), HostID: host.Bytes,
	}
}

func (h *hierarchyFixture) checkScaleProjection(t *testing.T, plan releases.Plan) {
	t.Helper()
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, h.ref)
	require(t, err)
	store, err := postgres.OpenWorker(h.ctx, h.workerDSN, h.ref.InstallationID, 3, postgres.DefaultLeaseTTL)
	require(t, err)
	defer store.Close()
	require(t, store.UpdateRollout(h.ctx, scope, h.app, func(state *releases.State) error { return state.Start(plan) }))
	for range 6 {
		var cmd releases.Command
		require(t, store.UpdateRollout(h.ctx, scope, h.app, func(state *releases.State) error {
			var err error
			cmd, _, err = state.Next(plan.OperationID)
			return err
		}))
		require(t, store.UpdateRollout(h.ctx, scope, h.app, func(state *releases.State) error {
			return state.Record(releases.Result{Token: cmd.Token, Effect: releases.Succeeded, ObservedAt: time.Now()})
		}))
	}
	var phase string
	var audits int
	require(t, h.admin.QueryRow(h.ctx, `
SELECT o.phase::text, (SELECT count(*) FROM codename.audit_events e
  WHERE e.org_id=o.org_id AND e.operation_id=o.id AND e.action='operation.scale' AND e.result='completed')
FROM codename.operations o WHERE o.org_id=$1 AND o.id=$2`, h.orgID(), plan.OperationID).Scan(&phase, &audits))
	if phase != "Succeeded" || audits != 1 {
		t.Fatalf("스케일 정산 상태와 감사 기록 불일치: phase=%s, audits=%d", phase, audits)
	}
}

func (h *hierarchyFixture) migrateScaleQueue(t *testing.T) {
	t.Helper()
	migrateFixtureQueue(t, h.ctx, h.admin, h.ref.InstallationID)
}

func migrateFixtureQueue(t *testing.T, ctx context.Context, admin *pgx.Conn, installation work.ID) {
	t.Helper()
	config, err := pgxpool.ParseConfig(admin.Config().ConnString())
	require(t, err)
	config.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require(t, err)
	defer pool.Close()
	require(t, queue.Migrate(ctx, pool))
	acl := strings.ReplaceAll(read(t, "../../../db/river-access.sql"), ":'INSTALLATION_ID'", fmt.Sprintf("'%s'", installation))
	_, err = pool.Exec(ctx, acl)
	require(t, err)
}

type noScaleReceipts struct{}

func (noScaleReceipts) VerifyReceipt(context.Context, ports.ID, []byte) (operations.VerifiedReceipt, error) {
	return operations.VerifiedReceipt{}, errcode.AGENT003
}

func scaleDeliveryFixture(ref model.ScopeRef, operation model.OperationID, target, agent work.ID,
	review deploy.Review, result chan<- ports.ApprovedStepRef) bootstrap.WorkerDependencies {
	return bootstrap.WorkerDependencies{
		Verifier: noScaleReceipts{},
		Dispatch: func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler {
			return func(context.Context, ports.DispatchNotice) error { return errcode.WORK003 }
		},
		Deployments: func(_ context.Context, notice ports.DispatchNotice) (*bootstrap.DeploymentEffect, error) {
			if notice.OperationID != operation {
				return nil, nil
			}
			step := review.Steps[0]
			return &bootstrap.DeploymentEffect{
				Scope: ref, Stage: step.Stage, Digest: step.EffectDigest, Target: target, Agent: agent,
				Evaluate: func(_ context.Context, _ ports.TenantTx, approved deploy.RatedStep) (deploy.Step, deploy.Vector, deploy.Vector, error) {
					return approved.Step, review.Base, review.Desired, nil
				},
			}, nil
		},
		DeploymentIssuer: heldIssuer(func(ctx context.Context, approved bootstrap.ApprovedDeploymentStep) error {
			select {
			case result <- approved.Reference:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}),
	}
}
