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

// cancelFixture accepts more releases of the fixture application and starts
// or cancels them as the worker and an operator do.
type cancelFixture struct {
	t                 *testing.T
	ctx, workerCtx    context.Context
	api, worker       *Store
	scope             ports.TenantScope
	system            model.TenantScope
	app               work.ID
	session           ports.HumanSession
	key               secretvalue.Value
	backend           *IdentityStore
	accepted          []model.OperationID
	revision          byte
	generation        work.Generation
	revisionByRelease map[model.OperationID]work.ID
}

func (f *cancelFixture) accept() model.OperationID {
	f.t.Helper()
	var base int64
	requirePlanSQL(f.t, f.api.InTenantTx(f.ctx, f.scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).raw.QueryRow(ctx, `SELECT generation FROM applications WHERE (org_id,id)=($1,$2)`,
			postgresID(f.scope.Ref().OrganizationID), postgresID(f.app)).Scan(&base)
	}))
	f.revision++
	revision := work.ID{f.revision}
	operation := acceptFixtureReplacement(f.t, f.ctx, f.api, f.scope, f.app, f.session, f.key, f.backend, revision, work.Generation(base)).Operation.ID
	f.accepted = append(f.accepted, operation)
	f.revisionByRelease[operation] = revision
	f.generation = work.Generation(base + 1)
	return operation
}

func (f *cancelFixture) plan(operation model.OperationID) releases.Plan {
	target := releases.Target{Ref: work.TargetRef{
		Kind: work.RuntimeDocker, AgentID: workID("00000000-0000-4000-8000-0000000000a6"),
		TargetID: workID("00000000-0000-4000-8000-0000000000a5"),
	}, ResourceID: work.ID{30}, HostID: workID("00000000-0000-4000-8000-0000000000a4")}
	return releases.Plan{OperationID: work.ID(operation), Generation: f.generation, Fence: work.ResourceFence(f.generation),
		Deployments: []releases.Deployment{{PlacementID: work.ID{26}, Targets: []releases.Target{target},
			Revision: releases.Revision{ID: f.revisionByRelease[operation], Digest: work.Digest{1}},
		}},
	}
}

func (f *cancelFixture) cancel(operation model.OperationID) {
	f.t.Helper()
	requirePlanSQL(f.t, f.api.InTenantTx(f.ctx, f.scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).requestCancellation(ctx, work.ID(operation))
	}))
}

func (f *cancelFixture) phase(operation model.OperationID) string {
	f.t.Helper()
	var phase string
	requirePlanSQL(f.t, f.api.InTenantTx(f.ctx, f.scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).raw.QueryRow(ctx, `SELECT phase::text FROM operations WHERE (org_id,id)=($1,$2)`,
			postgresID(f.scope.Ref().OrganizationID), postgresID(work.ID(operation))).Scan(&phase)
	}))
	return phase
}

// running reports the operation of the application's rollout checkpoint
// while its run is still in progress.
func (f *cancelFixture) running() work.ID {
	f.t.Helper()
	var operation work.ID
	readOnly := errors.New("fixture reads the checkpoint only")
	wantError(f.t, f.worker.UpdateRollout(f.workerCtx, f.system, f.app, func(state *releases.State) error {
		if state.Run != nil && (state.Run.Status == releases.Pending || state.Run.Status == releases.EffectUnknown) {
			operation = state.Run.Plan.OperationID
		}
		return readOnly
	}), readOnly)
	return operation
}

// verifyCancelledReleases (followup reverify H6, E2E-15): a release whose
// cancellation settles leaves no rollout in progress that refuses the
// application's next release with E-RES-002.
func verifyCancelledReleases(t *testing.T, ctx, workerCtx context.Context, api, worker *Store, scope ports.TenantScope,
	app work.ID, session ports.HumanSession, key secretvalue.Value, backend *IdentityStore) []model.OperationID {
	t.Helper()
	actor, err := model.NewSubject(model.SubjectID{29}, model.SubjectSystem)
	requireOK(t, err)
	system, err := model.NewTenantScope(actor, work.ScopeEnvironment, scope.Ref())
	requireOK(t, err)
	f := &cancelFixture{t: t, ctx: ctx, workerCtx: workerCtx, api: api, worker: worker, scope: scope, system: system, app: app,
		session: session, key: key, backend: backend, revision: 31, revisionByRelease: map[model.OperationID]work.ID{}}

	// The worker has read the release's operation and approval, and its
	// cancellation settles before the rollout start commits: the settlement
	// found no rollout of the operation to close, so the start refuses it.
	before := f.accept()
	f.cancel(before)
	requirePlanSQL(t, worker.HoldUnacknowledged(workerCtx, scope.Ref().OrganizationID))
	if phase := f.phase(before); phase != string(model.OperationCancelled) {
		t.Fatalf("release cancelled before its start settled as %s", phase)
	}
	wantError(t, worker.StartAdoptableRollout(workerCtx, system, app, f.plan(before)), errcode.WORK003)
	if running := f.running(); running != (work.ID{}) {
		t.Fatalf("the release cancelled before its start left rollout %s in progress", running)
	}
	t.Log("실제 PostgreSQL: 승인 조회 뒤 취소가 정산된 릴리스는 롤아웃을 시작하지 않음")

	// The worker started the rollout for a node that is not connected, and
	// the cancellation came before any step started: the database settles it
	// at once (settle_unstarted_cancellation), without the settlement that
	// closes the rollout. The next release still starts.
	started := f.accept()
	requirePlanSQL(t, worker.StartAdoptableRollout(workerCtx, system, app, f.plan(started)))
	f.cancel(started)
	if phase := f.phase(started); phase != string(model.OperationCancelled) {
		t.Fatalf("release cancelled before any step settled as %s", phase)
	}
	if running := f.running(); running != work.ID(started) {
		t.Fatalf("the started release's rollout is %s, want %s in progress", running, work.ID(started))
	}
	next := f.accept()
	requirePlanSQL(t, worker.StartAdoptableRollout(workerCtx, system, app, f.plan(next)))
	if running := f.running(); running != work.ID(next) {
		t.Fatalf("the next release's rollout is %s, want %s in progress", running, work.ID(next))
	}
	// Leave the application idle for the checks after this one.
	f.cancel(next)
	t.Log("실제 PostgreSQL: 단계 시작 전 즉시 취소된 릴리스의 롤아웃이 다음 릴리스 시작을 막지 않음")
	return f.accepted
}
