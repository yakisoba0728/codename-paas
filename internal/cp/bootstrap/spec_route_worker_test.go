package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type staticSpecRoute struct {
	work  ports.SpecRouteWork
	found bool
}

func (s staticSpecRoute) ReadSpecRouteWork(context.Context, ports.DispatchNotice) (ports.SpecRouteWork, bool, error) {
	return s.work, s.found, nil
}

func TestSpecRouteDispatchDelegatesApprovedWork(t *testing.T) {
	notice := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ports.ID{1}},
		OperationID: ports.OperationID{2}, Step: 2, TrustGeneration: 3}
	work := ports.SpecRouteWork{Notice: notice, PlanID: ports.ID{4}, PlanDigest: ports.Digest{5},
		RouteID: ports.ID{6}, Generation: work.Generation(7), Desired: json.RawMessage(`{"port":"http"}`)}
	source := staticSpecRoute{work: work, found: true}
	next := func(context.Context, ports.DispatchNotice) error {
		t.Fatal("스펙 라우트 작업이 다음 처리기로 전달됨")
		return nil
	}
	deliver := specRouteDispatch(source, nil, next)
	err := deliver(t.Context(), notice)
	var deferred interface{ ExecutorUnavailable() bool }
	if !errors.As(err, &deferred) || !deferred.ExecutorUnavailable() {
		t.Fatalf("실행기를 기다리는 작업에 기록 가능한 사유가 없음: %v", err)
	}
	called := false
	deliver = specRouteDispatch(source, func(_ context.Context, received ports.SpecRouteWork) error {
		called = true
		if received.Notice != notice || received.PlanID != work.PlanID || received.PlanDigest != work.PlanDigest ||
			received.RouteID != work.RouteID || received.Generation != work.Generation || string(received.Desired) != string(work.Desired) {
			t.Fatal("실행기에 승인된 스펙 라우트와 다른 내용이 전달됨")
		}
		return nil
	}, next)
	if err := deliver(t.Context(), notice); err != nil || !called {
		t.Fatalf("스펙 라우트 실행 호출 결과: %v", err)
	}
}
