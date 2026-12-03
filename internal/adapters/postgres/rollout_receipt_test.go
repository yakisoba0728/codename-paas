package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestProductRolloutPrepareReceiptAdvancesOnlyItsMatchingCommand(t *testing.T) {
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}}
	application, assignment, placement, operation := work.ID{3}, work.ID{4}, work.ID{5}, work.ID{6}
	revision := releases.Revision{ID: work.ID{7}, Digest: work.Digest{1}}
	release := prepareRolloutReceipt{app: application}
	if err := release.state.Start(releases.Plan{OperationID: operation, Generation: 1, Fence: 1, Deployments: []releases.Deployment{
		{PlacementID: placement, Revision: revision, Targets: []releases.Target{{Ref: target, ResourceID: assignment, HostID: work.ID{8}}}},
	}}); err != nil {
		t.Fatal(err)
	}
	command, found, err := release.state.Next(operation)
	if err != nil || !found {
		t.Fatalf("준비 명령 없음: %v", err)
	}
	fence := ports.LeaseFence{Key: ports.StepKey{OperationID: ports.OperationID(operation)}, WorkDigest: work.Digest{8}}
	receipt := ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{
		Outcome: runtime.OutcomeObserved, Resource: work.ResourceRef{ID: application, Generation: 1, Fence: 1},
	}}
	now := time.Now()
	wrong := receipt
	wrong.Result.Resource.ID = assignment
	if _, err := release.prepareResult(fence, wrong, target.TargetID, target.AgentID, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("발급 자원과 다른 영수증이 수용됨: %v", err)
	}
	if _, err := release.prepareResult(fence, receipt, target.TargetID, work.ID{9}, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("다른 에이전트의 영수증이 수용됨: %v", err)
	}
	result, err := release.prepareResult(fence, receipt, target.TargetID, target.AgentID, now)
	if err != nil || result.Token != command.Token {
		t.Fatalf("준비 영수증의 명령을 복원하지 못함: %v", err)
	}
	if err := release.state.Record(result); err != nil {
		t.Fatal(err)
	}
	next, found, err := release.state.Next(operation)
	if err != nil || !found || next.Token.Phase != releases.Verify || next.Token.Sequence != 2 {
		t.Fatalf("후속 단계가 Verify가 아님: %+v, %v", next, err)
	}
	if _, err := release.prepareResult(fence, receipt, target.TargetID, target.AgentID, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("준비 영수증이 Verify를 완료함: %v", err)
	}
}
