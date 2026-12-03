package rollout

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/domain/placement"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type approval struct {
	plan releases.Plan
	err  error
}

func (a approval) Resolve(context.Context, Application, model.OperationID) (releases.Plan, error) {
	return a.plan, a.err
}

type memoryStore struct {
	mu    sync.Mutex
	state releases.State
}

func (s *memoryStore) Update(_ context.Context, _ Application, update func(*releases.State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return update(&s.state)
}

type dispatch struct {
	mu          sync.Mutex
	submissions map[releases.Token]releases.Command
	failFirst   bool
}

func (d *dispatch) Submit(_ context.Context, _ Application, command releases.Command) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	prior, exists := d.submissions[command.Token]
	if exists && prior != command {
		return errcode.WORK001
	}
	d.submissions[command.Token] = command
	if d.failFirst {
		d.failFirst = false
		return context.DeadlineExceeded
	}
	return nil
}

func application(t *testing.T) Application {
	t.Helper()
	subject, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(subject, work.ScopeEnvironment, model.ScopeRef{
		InstallationID: work.ID{2}, OrganizationID: work.ID{3}, ProjectID: work.ID{4}, EnvironmentID: work.ID{5},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Application{Scope: scope, ID: work.ID{6}}
}

func approvedPlan() releases.Plan {
	target := releases.Target{ResourceID: work.ID{12}, HostID: work.ID{13},
		Ref: work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{14}, AgentID: work.ID{15}}}
	return releases.Plan{OperationID: work.ID{7}, Generation: 3, Fence: 5, Deployments: []releases.Deployment{
		{PlacementID: work.ID{8}, Revision: releases.Revision{ID: work.ID{9}, Digest: work.Digest{10}}, Targets: []releases.Target{target}},
	}}
}

func TestSubmitRetryUsesPersistedToken(t *testing.T) {
	plan := approvedPlan()
	op := model.OperationID(plan.OperationID)
	queue := &dispatch{submissions: make(map[releases.Token]releases.Command), failFirst: true}
	store := &memoryStore{}
	w := Worker{Approval: approval{plan: plan}, Store: store, Dispatch: queue}
	app := application(t)
	if err := w.Start(t.Context(), app, op); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Advance(t.Context(), app, op); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("응답 유실을 재현하지 못함: %v", err)
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if ok, err := w.Advance(t.Context(), app, op); !ok || err != nil {
				t.Errorf("제출 재시도: %v, %v", ok, err)
			}
		})
	}
	group.Wait()
	if len(queue.submissions) != 1 {
		t.Fatalf("업무 토큰 중복: %d", len(queue.submissions))
	}

	token := store.state.Run.Current.Token
	result := releases.Result{Token: token, Effect: releases.Unknown, ObservedAt: time.Now()}
	if err := w.Record(t.Context(), app, result); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.Advance(t.Context(), app, op); ok || err != nil {
		t.Fatalf("효과 불명 작업 재제출: %v, %v", ok, err)
	}
}

func TestStartDoesNotUseUnapprovedPlan(t *testing.T) {
	app := application(t)
	plan := approvedPlan()
	w := Worker{Approval: approval{err: errcode.WORK003}}
	if err := w.Start(t.Context(), app, model.OperationID(plan.OperationID)); !errors.Is(err, errcode.WORK003) {
		t.Fatal(err)
	}
	w.Approval = approval{plan: plan}
	if err := w.Start(t.Context(), app, model.OperationID{99}); !errors.Is(err, errcode.WORK001) {
		t.Fatal(err)
	}
}

type reservations struct {
	snapshot placement.Snapshot
	saved    []placement.Plan
}

func (r *reservations) Reserve(_ context.Context, _ model.TenantScope, _ model.OperationID, _ work.ID,
	resolve func(placement.Snapshot) (placement.Plan, error)) (placement.Plan, error) {
	plan, err := resolve(r.snapshot)
	if err == nil {
		r.saved = append(r.saved, plan)
	}
	return plan, err
}

func TestReserveRejectsChangedApproval(t *testing.T) {
	plan := approvedPlan()
	target := plan.Deployments[0].Targets[0]
	member := placement.Candidate{
		Target: inventory.Target{Ref: target.Ref, NodeID: target.HostID,
			Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29"}},
		Eligible: true,
	}
	store := &reservations{snapshot: placement.Snapshot{Generation: 2, Members: []placement.Candidate{member}}}
	app := application(t)
	request := placement.Request{PlacementID: plan.Deployments[0].PlacementID, Runtime: work.RuntimeDocker, Replicas: 1}
	approved, err := placement.Resolve(request, store.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	op := model.OperationID(plan.OperationID)
	if _, err := Reserve(t.Context(), store, app.Scope, op, request, approved); err != nil || len(store.saved) != 1 {
		t.Fatalf("승인된 예약 저장 실패: %v", err)
	}
	store.snapshot.Generation++
	_, err = Reserve(t.Context(), store, app.Scope, op, request, approved)
	if !errors.Is(err, errcode.RES002) || len(store.saved) != 1 {
		t.Fatalf("오래된 예약 승인으로 저장됨: %v", err)
	}
}

type images struct {
	references ImageReferences
	deletes    []work.Digest
}

func (i *images) WithDigest(ctx context.Context, _ work.Digest, check func(context.Context, ImageReferences) error) error {
	return check(ctx, i.references)
}

func (i *images) Delete(_ context.Context, digest work.Digest) error {
	i.deletes = append(i.deletes, digest)
	return nil
}

func TestGCChecksRolloutAndRuntimeReferences(t *testing.T) {
	plan := approvedPlan()
	var state releases.State
	if err := state.Start(plan); err != nil {
		t.Fatal(err)
	}
	fixture := &images{references: ImageReferences{Releases: []releases.State{state}, InUse: []work.Digest{{11}}}}
	for _, digest := range []work.Digest{plan.Deployments[0].Revision.Digest, {11}} {
		if err := DeleteUnusedImage(t.Context(), fixture, fixture, digest); !errors.Is(err, errcode.RES002) {
			t.Fatal(err)
		}
	}
	if len(fixture.deletes) != 0 {
		t.Fatal("보호 이미지 삭제")
	}
	unused := work.Digest{12}
	collection := ImageGC{Store: fixture, Registry: fixture, Candidates: func(context.Context) ([]work.Digest, error) {
		return []work.Digest{plan.Deployments[0].Revision.Digest, {11}, unused}, nil
	}}
	if err := collection.Run(t.Context()); err != nil || len(fixture.deletes) != 1 || fixture.deletes[0] != unused {
		t.Fatalf("미사용 이미지 삭제 결과: %v, %v", fixture.deletes, err)
	}
}
