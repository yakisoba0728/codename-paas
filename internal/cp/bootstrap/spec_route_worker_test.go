package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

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
	deliver := specRouteDispatch(source, nil, nil, next)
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
	}, nil, next)
	if err := deliver(t.Context(), notice); err != nil || !called {
		t.Fatalf("스펙 라우트 실행 호출 결과: %v", err)
	}
}

func TestRouteWaitReleaseFollowsFinishedExecutorWait(t *testing.T) {
	notice := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ports.ID{1}}, OperationID: ports.OperationID{2}, Step: 1}
	recordFailed, releaseFailed := errors.New("record"), errors.New("release")
	once := []ports.RouteWaitRelease{{Organization: notice.OrganizationID, Operation: notice.OperationID}}
	for name, test := range map[string]struct {
		delay              time.Duration
		recorded, released error
		asked              []ports.RouteWaitRelease
		want               error
	}{
		"still waiting":       {delay: time.Minute},
		"wait not recorded":   {recorded: recordFailed, want: recordFailed},
		"wait finished":       {asked: once},
		"release unconfirmed": {released: releaseFailed, asked: once, want: releaseFailed},
	} {
		t.Run(name, func(t *testing.T) {
			var asked []ports.RouteWaitRelease
			release := RouteWaitReleaser(func(_ context.Context, ref ports.RouteWaitRelease) error {
				asked = append(asked, ref)
				return test.released
			})
			record := func(_ context.Context, got ports.DispatchNotice) (time.Duration, error) {
				if got != notice {
					t.Fatal("대기 기록에 다른 전달이 넘어감")
				}
				return test.delay, test.recorded
			}
			delay, err := release.afterExecutorWait(record)(t.Context(), notice)
			if delay != test.delay || !errors.Is(err, test.want) {
				t.Fatalf("대기 기록 결과: %v, %v", delay, err)
			}
			if !slices.Equal(asked, test.asked) {
				t.Fatalf("api 해제 요청: %+v", asked)
			}
			if delay, err := RouteWaitReleaser(nil).afterExecutorWait(record)(t.Context(), notice); delay != test.delay || !errors.Is(err, test.recorded) {
				t.Fatalf("해제 경로가 없는 worker의 대기 기록 결과: %v, %v", delay, err)
			}
		})
	}
}

func TestSpecRouteDispatchRetriesReleaseOfEndedWork(t *testing.T) {
	notice := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ports.ID{1}}, OperationID: ports.OperationID{2}, Step: 1}
	unconfirmed := errors.New("release")
	var asked int
	release := RouteWaitReleaser(func(_ context.Context, ref ports.RouteWaitRelease) error {
		asked++
		if ref.Organization != notice.OrganizationID || ref.Operation != notice.OperationID {
			t.Fatal("다른 연산의 해제를 요청함")
		}
		return unconfirmed
	})
	ended := staticSpecRoute{found: true}
	execute := func(context.Context, ports.SpecRouteWork) error {
		t.Fatal("끝난 라우트 작업을 실행기에 넘김")
		return nil
	}
	if err := specRouteDispatch(ended, execute, release, nil)(t.Context(), notice); !errors.Is(err, unconfirmed) || asked != 1 {
		t.Fatalf("끝난 라우트 작업의 재전달이 해제를 다시 요청하지 않음: %v", err)
	}
	if err := specRouteDispatch(ended, execute, nil, nil)(t.Context(), notice); err != nil {
		t.Fatalf("해제 경로가 없는 worker의 재전달 결과: %v", err)
	}
}
