//go:build integration

package docker_test

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/client"
)

func testStatefulRestart(t *testing.T, n node, digest work.Digest) {
	t.Helper()
	prior := placement(n, 0x49, fixtureRepo, digest)
	prior.Docker.Availability = "stateful"
	prior.Docker.Volumes = []runtime.DockerVolume{{
		ClaimID: work.ID{0x49}, PinnedTargetID: n.target.TargetID, MountPath: "/data",
	}}
	apply(t, n, prior)
	oldID := containerID(n.ctx, n, prior)
	var sawStopped bool
	executor, err := docker.New(n.engine, prior.Docker.InstallationID, n.target, docker.Options{
		Readiness: func(ctx context.Context, _ runtime.DockerReplica) (runtime.PublicProbe, error) {
			old, err := n.engine.ContainerInspect(ctx, oldID, client.ContainerInspectOptions{})
			if err != nil {
				return runtime.PublicProbe{}, err
			}
			sawStopped = sawStopped || !old.Container.State.Running
			return runtime.PublicProbe{StatusCode: 503}, nil
		},
	})
	check(t, err)
	next := prior
	next.Resource.Generation++
	next.Resource.Fence++
	next.RestartOrdinal = 1
	ctx, cancel := context.WithTimeout(n.ctx, 9*time.Second)
	defer cancel()
	command := bind(n.target, plan(t, n, next).Actions[0])
	receipt, err := executor.Apply(ctx, command)
	if err == nil || receipt.Outcome != runtime.OutcomeRejected || !sawStopped {
		t.Fatalf("중단 후 실패 결과 불일치: %+v, %v, stopped=%t", receipt, err, sawStopped)
	}
	old := must(n.engine.ContainerInspect(n.ctx, oldID, client.ContainerInspectOptions{}))
	if !old.Container.State.Running {
		t.Fatal("기존 컨테이너 복구 실패")
	}
	if _, err := n.engine.ContainerInspect(n.ctx, name(next), client.ContainerInspectOptions{}); err == nil {
		t.Fatal("실패한 후보가 남음")
	}
}
