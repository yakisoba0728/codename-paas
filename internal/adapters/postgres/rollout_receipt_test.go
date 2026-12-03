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
	release := rolloutReceipt{app: application}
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
	if _, err := release.result(fence, wrong, target.TargetID, target.AgentID, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("발급 자원과 다른 영수증이 수용됨: %v", err)
	}
	if _, err := release.result(fence, receipt, target.TargetID, work.ID{9}, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("다른 에이전트의 영수증이 수용됨: %v", err)
	}
	result, err := release.result(fence, receipt, target.TargetID, target.AgentID, now)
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
	if _, err := release.result(fence, receipt, target.TargetID, target.AgentID, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("준비 영수증이 Verify를 완료함: %v", err)
	}
}

func TestRolloutReceiptRequiresTheIssuedDigestAndActiveStep(t *testing.T) {
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}}
	operation, resource := work.ID{3}, work.ID{4}
	binding := releases.ReceiptBinding{
		Step: 2, Digest: work.Digest{5}, ResourceID: resource, Generation: 7, RestartOrdinal: 8,
		Target: work.ID{6}, Agent: work.ID{7},
	}
	token := releases.Token{OperationID: operation, Sequence: 3, Phase: releases.Shift, Target: target}
	command := &releases.Command{Token: token, Restart: true, Ordinal: binding.RestartOrdinal, Receipt: &binding}
	release := rolloutReceipt{state: releases.State{Run: &releases.Run{Current: command}}}
	fence := ports.LeaseFence{Key: ports.StepKey{OperationID: ports.OperationID(operation), Step: binding.Step}, WorkDigest: binding.Digest}
	receipt := ports.StepReceipt{WorkDigest: binding.Digest, Result: runtime.Receipt{
		Resource: work.ResourceRef{ID: resource, Generation: binding.Generation, Fence: 1}, Outcome: runtime.OutcomeObserved,
	}}
	now := time.Now()
	for _, tc := range []struct {
		name string
		edit func(*releases.Command, *ports.LeaseFence, *ports.StepReceipt)
	}{
		{"발급 근거 없음", func(cmd *releases.Command, _ *ports.LeaseFence, _ *ports.StepReceipt) { cmd.Receipt = nil }},
		{"다른 작업", func(_ *releases.Command, f *ports.LeaseFence, _ *ports.StepReceipt) { f.Key.OperationID[0]++ }},
		{"다음 단계 선행", func(_ *releases.Command, f *ports.LeaseFence, _ *ports.StepReceipt) { f.Key.Step++ }},
		{"이전 단계 재사용", func(_ *releases.Command, f *ports.LeaseFence, _ *ports.StepReceipt) { f.Key.Step-- }},
		{"다른 발급 내용", func(_ *releases.Command, f *ports.LeaseFence, r *ports.StepReceipt) {
			f.WorkDigest[0]++
			r.WorkDigest = f.WorkDigest
		}},
		{"다른 재시작 순번", func(cmd *releases.Command, _ *ports.LeaseFence, _ *ports.StepReceipt) {
			other := *cmd.Receipt
			other.RestartOrdinal++
			cmd.Receipt = &other
		}},
		{"이전 자원 세대", func(_ *releases.Command, _ *ports.LeaseFence, r *ports.StepReceipt) {
			r.Result.Resource.Generation--
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, lease, evidence := *command, fence, receipt
			tc.edit(&cmd, &lease, &evidence)
			release.state.Run.Current = &cmd
			if _, err := release.result(lease, evidence, binding.Target, binding.Agent, now); !errors.Is(err, errcode.AGENT003) {
				t.Fatalf("허용되지 않은 영수증의 결과: %v", err)
			}
		})
	}
	release.state.Run.Current = command
	if _, err := release.result(fence, receipt, target.TargetID, target.AgentID, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("워크로드 에이전트의 전환 영수증이 허용됨: %v", err)
	}
	result, err := release.result(fence, receipt, binding.Target, binding.Agent, now)
	if err != nil || result.Token != token || result.Effect != releases.Succeeded {
		t.Fatalf("정상 영수증 결과: %+v, %v", result, err)
	}
	receipt.Result.Code = string(errcode.RUN002)
	result, err = release.result(fence, receipt, binding.Target, binding.Agent, now)
	if err != nil || result.Effect != releases.Failed {
		t.Fatalf("실패 코드를 가진 완료 영수증의 결과: %+v, %v", result, err)
	}
}

func TestKubernetesShiftReceiptRequiresItsConnector(t *testing.T) {
	target := work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{1}, AgentID: work.ID{2}}
	operation := work.ID{3}
	binding := releases.ReceiptBinding{Step: 2, Digest: work.Digest{4}, ResourceID: work.ID{5}, Generation: 1}
	token := releases.Token{OperationID: operation, Sequence: 3, Phase: releases.Shift, Target: target}
	release := rolloutReceipt{state: releases.State{Run: &releases.Run{Current: &releases.Command{Token: token, Receipt: &binding}}}}
	fence := ports.LeaseFence{
		Key: ports.StepKey{OperationID: ports.OperationID(operation), Step: binding.Step}, WorkDigest: binding.Digest,
	}
	receipt := ports.StepReceipt{WorkDigest: binding.Digest, Result: runtime.Receipt{
		Resource: work.ResourceRef{ID: binding.ResourceID, Generation: binding.Generation, Fence: 1},
		Outcome:  runtime.OutcomeObserved,
	}}
	now := time.Now()
	if _, err := release.result(fence, receipt, target.TargetID, work.ID{6}, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("다른 커넥터의 전환 영수증 결과: %v", err)
	}
	if _, err := release.result(fence, receipt, target.TargetID, target.AgentID, now); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("대상과 커넥터에 결속되지 않은 전환 영수증 결과: %v", err)
	}
	binding.Target, binding.Agent = target.TargetID, target.AgentID
	result, err := release.result(fence, receipt, target.TargetID, target.AgentID, now)
	if err != nil || result.Token != token || result.Effect != releases.Succeeded {
		t.Fatalf("서명된 커넥터의 전환 영수증 결과: %+v, %v", result, err)
	}
}
