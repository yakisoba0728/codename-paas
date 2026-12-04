//go:build integration

package docker_test

import (
	"maps"
	"path/filepath"
	"testing"

	adapter "github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/agent/journal"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/client"
)

func testSameRevisionNewRelease(t *testing.T, n node, digest work.Digest) {
	t.Helper()
	ctx := n.ctx
	local := must(journal.Open(ctx, filepath.Join(t.TempDir(), "node.sqlite"), n.target.AgentID.String()))
	t.Cleanup(func() { check(t, local.Close()) })
	n.executor = must(adapter.New(n.engine, work.ID{1}, n.target, adapter.Options{Journal: local}))
	in := placement(n, 0x52, fixtureRepo, digest)
	var original client.ContainerInspectResult
	var applied runtime.AppliedResource
	for generation := byte(1); generation <= 2; generation++ {
		in.Resource.Generation, in.Resource.Fence = work.Generation(generation), work.ResourceFence(generation)
		key := work.WorkKey{
			InstallationID: in.Docker.InstallationID, OrganizationID: in.Docker.OrganizationID,
			OperationID: work.ID{0x53, generation}, TargetID: in.Target.TargetID, Step: 1,
		}
		workDigest := work.Digest{generation}
		signed := &workcodec.SignedEnvelope{
			AgentId: n.target.AgentID.String(), TargetId: n.target.TargetID.String(),
			ResourceId: in.Resource.ID.String(), OperationId: key.OperationID.String(),
			ResourceGeneration: uint64(generation), ResourceFence: uint64(generation),
			Attempt: 1, Step: 1, Sequence: uint64(generation), LeaseFence: 1,
			WorkDigest: workDigest[:],
			Input: &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{
				EnsureRevision: &agentv1.EnsureRevision{RevisionId: in.RevisionID.String()},
			}},
		}
		accept, fresh, err := local.Accept(ctx, signed, "lab")
		if err != nil || !fresh {
			t.Fatalf("저널 수락: %t, %v", fresh, err)
		}
		bound := must(runtime.BindVerifiedEnvelope(key, n.target, must(runtime.NewDockerAction(in)), workDigest))
		receipt := must(n.executor.Apply(ctx, bound))
		beforeFinish := observe(t, n, in)
		if beforeFinish.Applied != applied || (generation == 1 && (beforeFinish.Ready || beforeFinish.RevisionID != (work.ID{}))) {
			t.Fatalf("완료 전 적용 단계 노출: %+v", beforeFinish)
		}
		if len(beforeFinish.Docker) != 1 || beforeFinish.Docker[0].Resource.Generation != 1 ||
			beforeFinish.Docker[0].Resource.Fence != 1 {
			t.Fatalf("생성 세대와 펜스가 관측과 다릅니다: %+v", beforeFinish.Docker)
		}
		if receipt.Outcome != runtime.OutcomeObserved || receipt.Resource.Fence != in.Resource.Fence {
			t.Fatalf("실행 영수증: %+v", receipt)
		}
		accept.ReceiptPhase, accept.ObservedGeneration = workcodec.Completed, uint64(generation)
		check(t, local.Finish(ctx, signed, accept, "lab"))
		current := must(n.engine.ContainerInspect(ctx, name(in), client.ContainerInspectOptions{}))
		if generation == 1 {
			original = current
		} else if current.Container.ID != original.Container.ID ||
			current.Container.State.StartedAt != original.Container.State.StartedAt ||
			!maps.Equal(current.Container.Config.Labels, original.Container.Config.Labels) {
			t.Fatal("같은 리비전 재실행이 컨테이너 ID, 시작 시각 또는 생성 라벨을 바꿈")
		}
		seen := observe(t, n, in)
		if seen.Resource.Generation != in.Resource.Generation || seen.Resource.Fence != 0 ||
			seen.RevisionID != in.RevisionID || seen.Applied.OperationID != key.OperationID ||
			seen.Applied.Step != key.Step || seen.Applied.WorkDigest != workDigest {
			t.Fatalf("SQLite 마지막 성공 단계와 다른 관측: %+v", seen)
		}
		applied = seen.Applied
	}
}
