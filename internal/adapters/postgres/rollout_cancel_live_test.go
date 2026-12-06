package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// verifyCancelledBeforeStart: the worker has read an accepted release's
// operation and approval, and the operation's cancellation settles before
// the rollout start commits. The cancellation finds no rollout of the
// operation to close, so the start refuses the stopped operation instead of
// recording a Pending run that refuses every later release of the
// application with E-RES-002 (followup reverify H6, E2E-15).
func verifyCancelledBeforeStart(t *testing.T, ctx, workerCtx context.Context, api, worker *Store, scope ports.TenantScope,
	app work.ID, session ports.HumanSession, key secretvalue.Value, backend *IdentityStore) model.OperationID {
	t.Helper()
	ref := scope.Ref()
	org := postgresID(ref.OrganizationID)
	var base int64
	requirePlanSQL(t, api.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).raw.QueryRow(ctx, `SELECT generation FROM applications WHERE (org_id,id)=($1,$2)`,
			org, postgresID(app)).Scan(&base)
	}))
	revision := work.ID{32}
	operation := acceptFixtureReplacement(t, ctx, api, scope, app, session, key, backend, revision, work.Generation(base)).Operation.ID
	requirePlanSQL(t, api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).requestCancellation(ctx, work.ID(operation))
	}))
	requirePlanSQL(t, worker.HoldUnacknowledged(workerCtx, ref.OrganizationID))
	var phase string
	requirePlanSQL(t, api.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).raw.QueryRow(ctx, `SELECT phase::text FROM operations WHERE (org_id,id)=($1,$2)`,
			org, postgresID(work.ID(operation))).Scan(&phase)
	}))
	if phase != string(model.OperationCancelled) {
		t.Fatalf("cancelled release settled as %s", phase)
	}
	actor, err := model.NewSubject(model.SubjectID{29}, model.SubjectSystem)
	requireOK(t, err)
	system, err := model.NewTenantScope(actor, work.ScopeEnvironment, ref)
	requireOK(t, err)
	target := releases.Target{Ref: work.TargetRef{
		Kind: work.RuntimeDocker, AgentID: workID("00000000-0000-4000-8000-0000000000a6"),
		TargetID: workID("00000000-0000-4000-8000-0000000000a5"),
	}, ResourceID: work.ID{30}, HostID: workID("00000000-0000-4000-8000-0000000000a4")}
	generation := work.Generation(base + 1)
	plan := releases.Plan{OperationID: work.ID(operation), Generation: generation, Fence: work.ResourceFence(generation),
		Deployments: []releases.Deployment{{PlacementID: work.ID{26}, Targets: []releases.Target{target},
			Revision: releases.Revision{ID: revision, Digest: work.Digest{1}},
		}},
	}
	wantError(t, worker.StartAdoptableRollout(workerCtx, system, app, plan), errcode.WORK003)
	readOnly := errors.New("fixture reads the checkpoint only")
	wantError(t, worker.UpdateRollout(workerCtx, system, app, func(state *releases.State) error {
		if state.Run == nil || state.Run.Plan.OperationID == plan.OperationID || state.Run.Status == releases.Pending {
			t.Error("the cancelled release left a Pending rollout that refuses the next release")
		}
		return readOnly
	}), readOnly)
	t.Log("실제 PostgreSQL: 승인 조회 뒤 취소가 정산된 릴리스는 롤아웃을 시작하지 않고 앱 체크포인트를 막지 않음")
	return operation
}
