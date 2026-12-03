//go:build integration

package docker_test

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

// R3V: 엔진 단절(DinD 노드 pause) 중 Apply·Observe가 '부재'로 오판하지 않는지, 복귀 뒤 writer 중복이 없는지.
func TestR3VDisconnect(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "disconnect"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID)
	n := nodes[0]
	host := must(client.New(client.FromEnv))
	t.Cleanup(func() { _ = host.Close() })

	first := pinned(n, 0xC0, 0xC1, digest, 0xC2, 1)
	apply(t, n, first)
	t.Logf("gen1 running writers=%d", runningOn(t, n, "cn-vol-"+first.Docker.Volumes[0].ClaimID.String()))

	must(host.ContainerPause(ctx, labs[0].Name, client.ContainerPauseOptions{}))
	paused := true
	t.Cleanup(func() {
		if paused {
			_, _ = host.ContainerUnpause(context.Background(), labs[0].Name, client.ContainerUnpauseOptions{})
		}
	})

	second := pinned(n, 0xC0, 0xC1, digest, 0xC3, 2)
	action := must(runtime.NewDockerAction(second))
	actx, cancel := context.WithTimeout(ctx, 5*time.Second)
	start := time.Now()
	receipt, err := n.executor.Apply(actx, bind(n.target, action))
	cancel()
	t.Logf("paused engine Apply(gen2): outcome=%v code=%q err=%v errcode=%s elapsed=%s", receipt.Outcome, receipt.Code, err, errcode.Of(err), time.Since(start).Round(time.Millisecond))
	if errcode.Of(err) != errcode.WORK002 || receipt.Outcome != runtime.OutcomeUnknown || receipt.Code != string(errcode.WORK002) {
		t.Error("단절 중 Apply가 관측 성공으로 보고됨")
	}

	octx, cancel := context.WithTimeout(ctx, 5*time.Second)
	obs, err := n.executor.Observe(octx, n.target, first.Resource)
	cancel()
	t.Logf("paused engine Observe: replicas=%d err=%v errcode=%s", len(obs.Docker), err, errcode.Of(err))
	if errcode.Of(err) != errcode.WORK002 || len(obs.Docker) != 0 {
		t.Error("단절 중 Observe가 '부재(복제본 0)'를 정상 관측으로 보고함: 다른 호스트 배치 오판 위험")
	}
	ccx, cancel := context.WithTimeout(ctx, 5*time.Second)
	caps, err := n.executor.Capabilities(ccx, n.target)
	cancel()
	t.Logf("paused engine Capabilities: diags=%v err=%v", caps.Diagnostics, err)
	if errcode.Of(err) != errcode.WORK002 {
		t.Fatalf("단절 중 capability 분류: %v", err)
	}
	other := nodes[1]
	rejected(t, other, action, string(errcode.AGENT003))
	volumes := must(other.engine.VolumeList(ctx, client.VolumeListOptions{}))
	if len(volumes.Items) != 0 {
		t.Fatal("단절된 writer의 볼륨을 다른 노드에서 생성했습니다.")
	}

	must(host.ContainerUnpause(ctx, labs[0].Name, client.ContainerUnpauseOptions{}))
	paused = false
	time.Sleep(2 * time.Second)
	after := observe(t, n, first)
	writers := runningOn(t, n, "cn-vol-"+first.Docker.Volumes[0].ClaimID.String())
	var gens []work.Generation
	for _, r := range after.Docker {
		gens = append(gens, r.Resource.Generation)
	}
	t.Logf("after reconnect: replicas gens=%v running writers=%d", gens, writers)
	if writers != 1 {
		t.Error("복귀 뒤 같은 볼륨에 writer 2개")
	}
	// 복귀 뒤 같은 gen2 재시도는 수렴해야 한다.
	receipt, err = n.executor.Apply(ctx, bind(n.target, action))
	if err != nil || receipt.Outcome != runtime.OutcomeObserved {
		t.Fatalf("복귀 후 작업 재시도: %+v, %v", receipt, err)
	}
	writers = runningOn(t, n, "cn-vol-"+first.Docker.Volumes[0].ClaimID.String())
	if writers != 1 || observe(t, n, second).RevisionID != second.RevisionID {
		t.Fatalf("복귀 후 현재 writer 수=%d, 기대 리비전=%s", writers, second.RevisionID)
	}
}
