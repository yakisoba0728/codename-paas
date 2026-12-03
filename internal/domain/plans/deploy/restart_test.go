package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestRestartPlanCapabilitiesAndRisk(t *testing.T) {
	request := RestartRequest{BaseGeneration: 1}
	target := RestartTarget{Placement: work.ID{1}, Target: work.ID{2}, Revision: work.ID{3},
		Service: "web", Replicas: 1, IssuedOrdinal: 8, AppliedOrdinal: 6, Runtime: work.RuntimeDocker}
	if _, err := AnalyzeRestart(request, []RestartTarget{target}); !errors.Is(err, errcode.RUN001) {
		t.Fatalf("능력 미광고 대상: %v", err)
	}
	target.SupportsRestart = true
	review, err := AnalyzeRestart(request, []RestartTarget{target})
	if err != nil || review.Risk != model.RiskSafe || len(review.Changes) != 1 ||
		review.Changes[0].Before != 6 || review.Changes[0].After != 9 || review.Changes[0].AdditionalReplicas != 1 {
		t.Fatalf("롤링 재시작 계획: %+v, %v", review, err)
	}
	target.SingleWriter = true
	review, err = AnalyzeRestart(request, []RestartTarget{target})
	if err != nil || review.Risk != model.RiskChange || review.Changes[0].Interruption != "single-writer-volume" ||
		review.Changes[0].AdditionalReplicas != 0 {
		t.Fatalf("중단 재시작 계획: %+v, %v", review, err)
	}
	target.Runtime = work.RuntimeKubernetes
	if _, err := AnalyzeRestart(request, []RestartTarget{target}); !errors.Is(err, errcode.RUN001) {
		t.Fatalf("K의 단일 writer 재시작: %v", err)
	}
}

func TestRestartRiskMatchesDockerReplacementOrder(t *testing.T) {
	for _, tc := range []struct {
		placement runtime.DockerPlacement
		reason    string
	}{
		{runtime.DockerPlacement{Availability: "replicated"}, ""},
		{runtime.DockerPlacement{Availability: "replicated", FixedPort: 8080}, "fixed-port"},
		{runtime.DockerPlacement{Availability: "replicated", Volumes: []runtime.DockerVolume{{MountPath: "/data"}}}, "single-writer-volume"},
	} {
		target := RestartTarget{Availability: tc.placement.Availability, FixedPort: tc.placement.FixedPort != 0, SingleWriter: len(tc.placement.Volumes) != 0}
		if reviewed := describeRestart(target); reviewed.Interruption != tc.reason ||
			(reviewed.Interruption != "") != tc.placement.StopBeforeStart() {
			t.Fatalf("replacement order diverged from the approved interruption: %+v", reviewed)
		}
	}
}

type restartRows struct {
	target   RestartTarget
	accepted RestartReview
	err      error
}

func (r *restartRows) ResolveRestart(context.Context, ports.TenantTx, ports.ScopedResource, RestartRequest) ([]RestartTarget, error) {
	return []RestartTarget{r.target}, r.err
}

func (r *restartRows) AcceptRestart(_ context.Context, _ ports.TenantTx, _ model.ChangePlan, _ ports.ScopedResource, review RestartReview) error {
	r.accepted = review
	return nil
}

func TestRestartApplyBindsReviewedOrdinalAndRisk(t *testing.T) {
	base := newProbe(t, work.ID{9})
	restart := &restartRows{target: RestartTarget{Placement: work.ID{1}, Target: work.ID{2}, Revision: work.ID{3},
		Service: "web", Replicas: 1, SupportsRestart: true, Runtime: work.RuntimeDocker}}
	store := Store{Plans: base, Restarts: restart}
	handler, ok := store.Registry(nil).Lookup(RestartAction)
	if !ok {
		t.Fatal("재시작 적용 핸들러가 등록되지 않음")
	}
	rows, err := store.InTenant(nil)
	assertError(t, err, nil)
	scope := base.boundary.Resource
	request := RestartRequest{BaseGeneration: scope.Resource.Generation, Service: "web"}
	input := toInput(t, request)
	subject := base.boundary.Access.Subject
	boundary, err := rows.Boundary(t.Context(), subject, RestartAction, scope, input)
	assertError(t, err, nil)
	plan := model.ChangePlan{ID: model.PlanID{7}, Action: RestartAction, Risk: boundary.Policy.Risk}
	base.meta = plans.Metadata{DiffDigest: boundary.DiffDigest, Resource: boundary.Resource, Input: input}
	assertError(t, handler(t.Context(), nil, plan), nil)
	if len(restart.accepted.Changes) != 1 || restart.accepted.Changes[0].After != 1 {
		t.Fatalf("승인된 순번 누락: %+v", restart.accepted)
	}
	restart.target.IssuedOrdinal++
	assertError(t, handler(t.Context(), nil, plan), errcode.PLAN003)
	restart.target.IssuedOrdinal--
	restart.target.Availability = "singleton"
	assertError(t, handler(t.Context(), nil, plan), errcode.PLAN003)
	restart.target.Availability = "stateful"
	boundary, err = rows.Boundary(t.Context(), subject, RestartAction, scope, input)
	assertError(t, err, nil)
	if boundary.Policy.Risk != model.RiskChange {
		t.Fatalf("재시작 중단에 따른 위험 상향 누락: %+v", boundary)
	}
	request.BaseGeneration++
	_, err = rows.Boundary(t.Context(), subject, RestartAction, scope, toInput(t, request))
	assertError(t, err, errcode.PLAN003)
	_, err = rows.Boundary(t.Context(), subject, RestartAction, scope, json.RawMessage(`{"invalid":true}`))
	assertError(t, err, errcode.REQ006)
	restart.err = errcode.RUN001
	_, err = rows.Boundary(t.Context(), subject, RestartAction, scope, input)
	assertError(t, err, errcode.RUN001)
}
