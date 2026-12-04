//go:build integration

package docker_test

import (
	"context"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	adapter "github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const whoami = "docker.io/traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"

func TestR3VDinD(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "regress"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID)
	t.Run("concurrent writers on one pinned volume", func(t *testing.T) { r3vConcurrentWriters(t, nodes[0], labs[0], digest) })
	t.Run("stale ensure after retire", func(t *testing.T) { r3vStaleAfterRetire(t, nodes[1], digest) })
	t.Run("forged partial labels", func(t *testing.T) { r3vForgedLabels(t, nodes[1], labs[1], digest) })
	t.Run("foreign container on managed volume", func(t *testing.T) { r3vForeignVolumeUser(t, nodes[2], labs[2], digest) })
	t.Run("same OCI digest as K (whoami)", func(t *testing.T) { r3vWhoami(t, nodes[2], labs[2]) })
}

func pinned(n node, res, claim byte, digest work.Digest, rev byte, gen uint64) runtime.ResolvedPlacement {
	in := placement(n, res, fixtureRepo, digest)
	in.RevisionID = work.ID{rev}
	in.Resource.Generation, in.Resource.Fence = work.Generation(gen), work.ResourceFence(gen)
	in.Docker.Volumes = []runtime.DockerVolume{{ClaimID: work.ID{claim}, PinnedTargetID: n.target.TargetID, MountPath: "/data"}}
	return in
}

func runningOn(t *testing.T, n node, volume string) int {
	t.Helper()
	list := must(n.engine.ContainerList(n.ctx, client.ContainerListOptions{Filters: client.Filters{}.Add("volume", volume)}))
	return len(list.Items)
}

func r3vConcurrentWriters(t *testing.T, n node, lab testkit.DinDNode, digest work.Digest) {
	second := must(lab.NewClient())
	t.Cleanup(func() { _ = second.Close() })
	other := must(adapter.New(second, work.ID{1}, n.target))
	violations := 0
	for round := byte(0); round < 6; round++ {
		a := pinned(n, 0x50+round, 0x60+round, digest, 0xA0+round, 1)
		b := pinned(n, 0x50+round, 0x60+round, digest, 0xB0+round, 2)
		var wg sync.WaitGroup
		start := make(chan struct{})
		var ra, rb runtime.Receipt
		var ea, eb error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			ra, ea = n.executor.Apply(n.ctx, bind(n.target, must(runtime.NewDockerAction(a))))
		}()
		go func() {
			defer wg.Done()
			<-start
			rb, eb = other.Apply(n.ctx, bind(n.target, must(runtime.NewDockerAction(b))))
		}()
		close(start)
		wg.Wait()
		vol := "cn-vol-" + work.ID{0x60 + round}.String()
		running := runningOn(t, n, vol)
		t.Logf("round %d: A(gen1)=%v/%s err=%v, B(gen2)=%v/%s err=%v, running writers on %s = %d", round, ra.Outcome, ra.Code, ea, rb.Outcome, rb.Code, eb, vol, running)
		if running != 1 || eb != nil || rb.Outcome != runtime.OutcomeObserved || (ea != nil && ra.Code != "E-AGENT-003") {
			violations++
		}
	}
	if violations != 0 {
		t.Errorf("단일 writer 위반: %d/6 라운드에서 같은 볼륨에 실행 중 컨테이너 2개", violations)
	}
}

func r3vStaleAfterRetire(t *testing.T, n node, digest work.Digest) {
	in := placement(n, 0x70, fixtureRepo, digest)
	apply(t, n, in)
	retire := placement(n, 0x70, fixtureRepo, digest)
	retire.Resource.Generation, retire.Resource.Fence = 2, 2
	retire.Docker.Operation = runtime.DockerRetire
	apply(t, n, retire)
	if len(observe(t, n, in).Docker) != 0 {
		t.Fatal("retire left a container")
	}
	reopened := must(adapter.New(n.engine, work.ID{1}, n.target))
	receipt, err := reopened.Apply(n.ctx, bind(n.target, must(runtime.NewDockerAction(in))))
	after := observe(t, n, in).Docker
	t.Logf("replayed gen1 ensure after gen2 retire: outcome=%v code=%q err=%v replicas=%+v", receipt.Outcome, receipt.Code, err, after)
	if receipt.Code != "E-AGENT-003" || err == nil || len(after) != 0 {
		t.Errorf("세대 역행: gen2 retire 뒤 gen1 ensure가 다시 컨테이너를 만들었다 (replicas=%d)", len(after))
	}
}

func r3vForgedLabels(t *testing.T, n node, lab testkit.DinDNode, digest work.Digest) {
	res := work.ID{0x80}
	forged := must(n.engine.ContainerCreate(n.ctx, client.ContainerCreateOptions{
		Name: lab.Name + "-foreign-label", Image: lab.ImageID,
		Config: &container.Config{Cmd: []string{"sleep", "600"}, Labels: map[string]string{
			"codename.example/installation": work.ID{1}.String(), "codename.example/target": n.target.TargetID.String(),
			"codename.example/resource": res.String(), "codename.example/organization": work.ID{0x99}.String(),
			"codename.example/generation": "9", "codename.example/fence": "9",
		}},
		HostConfig: &container.HostConfig{NetworkMode: "none"},
	}))
	must(n.engine.ContainerStart(n.ctx, forged.ID, client.ContainerStartOptions{}))
	before := must(n.engine.ContainerInspect(n.ctx, forged.ID, client.ContainerInspectOptions{}))
	in := placement(n, 0x80, fixtureRepo, digest)
	for _, op := range []runtime.DockerOperation{runtime.DockerEnsure, runtime.DockerRetire} {
		in.Docker.Operation = op
		receipt, err := n.executor.Apply(n.ctx, bind(n.target, must(runtime.NewDockerAction(in))))
		t.Logf("op=%d vs forged foreign-org labels: outcome=%v code=%q err=%v", op, receipt.Outcome, receipt.Code, err)
		if err == nil {
			t.Errorf("forged label container did not block op %d", op)
		}
	}
	_, obsErr := n.executor.Observe(n.ctx, n.target, in.Resource)
	t.Logf("Observe with a forged-label container present: err=%v", obsErr)
	after := must(n.engine.ContainerInspect(n.ctx, forged.ID, client.ContainerInspectOptions{}))
	if after.Container.State.StartedAt != before.Container.State.StartedAt || after.Container.State.Status != container.StateRunning {
		t.Error("위조 라벨 컨테이너가 변경됨")
	}
}

func r3vForeignVolumeUser(t *testing.T, n node, lab testkit.DinDNode, digest work.Digest) {
	in := pinned(n, 0x90, 0x91, digest, 5, 1)
	apply(t, n, in)
	stop := pinned(n, 0x90, 0x91, digest, 5, 1)
	stop.Docker.Operation = runtime.DockerRetire
	apply(t, n, stop)
	vol := "cn-vol-" + work.ID{0x91}.String()
	foreign := must(n.engine.ContainerCreate(n.ctx, client.ContainerCreateOptions{
		Name: lab.Name + "-foreign-volume", Image: lab.ImageID,
		Config:     &container.Config{Cmd: []string{"sleep", "600"}},
		HostConfig: &container.HostConfig{NetworkMode: "none", Mounts: []mount.Mount{{Type: mount.TypeVolume, Source: vol, Target: "/mnt"}}},
	}))
	must(n.engine.ContainerStart(n.ctx, foreign.ID, client.ContainerStartOptions{}))
	again := pinned(n, 0x90, 0x91, digest, 6, 2)
	receipt, err := n.executor.Apply(n.ctx, bind(n.target, must(runtime.NewDockerAction(again))))
	t.Logf("ensure while an unlabeled container uses the claim: outcome=%v code=%q err=%v running=%d", receipt.Outcome, receipt.Code, err, runningOn(t, n, vol))
	if err == nil || runningOn(t, n, vol) != 1 {
		t.Errorf("foreign writer on managed volume not respected")
	}
	state := must(n.engine.ContainerInspect(n.ctx, foreign.ID, client.ContainerInspectOptions{}))
	if state.Container.State.Status != container.StateRunning {
		t.Error("소유 외 컨테이너가 멈춤")
	}
}

func r3vWhoami(t *testing.T, n node, lab testkit.DinDNode) {
	var digest work.Digest
	_, hexDigest, _ := strings.Cut(whoami, "@sha256:")
	copy(digest[:], must(hex.DecodeString(hexDigest)))
	in := placement(n, 0xA0, "docker.io/traefik/whoami", digest)
	in.Docker.Port = 80
	loadWhoami(t, n, lab)
	p := plan(t, n, in)
	receipt, err := n.executor.Apply(n.ctx, bind(n.target, p.Actions[0]))
	t.Logf("executor pull+ensure whoami: outcome=%v code=%q err=%v", receipt.Outcome, receipt.Code, err)
	if err != nil {
		t.Fatalf("D 실행기가 K와 같은 digest를 실행하지 못함: %v", err)
	}
	img := must(n.engine.ImageInspect(n.ctx, whoami))
	t.Logf("whoami in node: RepoDigests=%v", img.RepoDigests)
	obs := observe(t, n, in)
	if len(obs.Docker) != 1 || !obs.Docker[0].Running || obs.Docker[0].ImageDigest != digest {
		t.Fatalf("whoami replica: %+v", obs.Docker)
	}
	netName := "cn-net-" + in.Docker.EnvironmentID.String() + "-" + in.ApplicationID.String()
	probe := must(n.engine.ContainerCreate(n.ctx, client.ContainerCreateOptions{
		Name: lab.Name + "-probe", Image: lab.ImageID,
		Config:     &container.Config{Cmd: []string{"wget", "-T", "3", "-qO-", "http://" + obs.Docker[0].Address + ":80/"}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(netName)},
	}))
	t.Cleanup(func() { _, _ = n.engine.ContainerRemove(n.ctx, probe.ID, client.ContainerRemoveOptions{Force: true}) })
	must(n.engine.ContainerStart(n.ctx, probe.ID, client.ContainerStartOptions{}))
	ctx, cancel := context.WithTimeout(n.ctx, 20*time.Second)
	defer cancel()
	wait := n.engine.ContainerWait(ctx, probe.ID, client.ContainerWaitOptions{})
	select {
	case <-wait.Result:
	case err := <-wait.Error:
		t.Fatal(err)
	}
	logs := must(n.engine.ContainerLogs(n.ctx, probe.ID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true}))
	body := must(io.ReadAll(io.LimitReader(logs, 8192)))
	t.Logf("D whoami@%s response:\n%s", digest, body)
	if !strings.Contains(string(body), "Hostname:") {
		t.Error("D에서 K와 같은 OCI digest의 실제 응답을 받지 못함")
	}
}

func loadWhoami(t *testing.T, n node, lab testkit.DinDNode) {
	t.Helper()
	if directory := os.Getenv("CN_TEST_DIND_IMAGE_DIR"); directory != "" {
		root, err := os.OpenRoot(directory)
		check(t, err)
		defer func() { check(t, root.Close()) }()
		archive, err := root.Open("whoami.tar")
		check(t, err)
		defer func() { check(t, archive.Close()) }()
		load := must(n.engine.ImageLoad(n.ctx, io.LimitReader(archive, 64<<20)))
		_, err = io.Copy(io.Discard, load)
		check(t, load.Close())
		check(t, err)
		_, err = n.engine.ImageInspect(n.ctx, whoami)
		check(t, err)
		return
	}
	// 직접 실행할 때는 호스트 이미지 저장소에서 네트워크가 없는 DinD 노드로 옮긴다.
	host := must(client.New(client.FromEnv))
	t.Cleanup(func() { _ = host.Close() })
	if _, err := host.ImageInspect(n.ctx, whoami); err != nil {
		check(t, must(host.ImagePull(n.ctx, whoami, client.ImagePullOptions{})).Wait(n.ctx))
	}
	tag := "docker.io/traefik/whoami:" + lab.Name
	must(host.ImageTag(n.ctx, client.ImageTagOptions{Source: whoami, Target: tag}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := host.ImageRemove(cleanup, tag, client.ImageRemoveOptions{})
		check(t, err)
	})
	archive := must(host.ImageSave(n.ctx, []string{tag}))
	data := must(io.ReadAll(io.LimitReader(archive, 64<<20)))
	check(t, archive.Close())
	t.Logf("saved archive digest=%s (기대 %s)", archiveDigest(t, data), whoami)
	load := must(n.engine.ImageLoad(n.ctx, strings.NewReader(string(data))))
	_, err := io.Copy(io.Discard, load)
	check(t, load.Close())
	check(t, err)
}
