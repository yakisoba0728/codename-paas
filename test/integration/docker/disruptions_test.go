//go:build integration

package docker_test

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

func TestDinDDisruptions(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "fault"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID)
	active := nodes[0]
	probe := placement(active, 70, fixtureRepo, digest)
	apply(t, active, probe)
	probeID := containerID(ctx, active, probe)
	target := placement(active, 71, fixtureRepo, digest)
	target.Docker.Volumes = []runtime.DockerVolume{{
		ClaimID: work.ID{72}, PinnedTargetID: active.target.TargetID, MountPath: "/data",
	}}
	apply(t, active, target)
	targetID := containerID(ctx, active, target)
	updateVolume(t, active, targetID)
	const body = "redeploy-keeps-this\n"
	replica := onlyReplica(t, active, target, true)
	assertHTTP(t, active, probeID, replica, body)

	if !t.Run("network_disconnect", func(t *testing.T) {
		inspection := must(active.engine.ContainerInspect(ctx, targetID, client.ContainerInspectOptions{}))
		networks := inspection.Container.NetworkSettings.Networks
		if len(networks) != 1 {
			t.Fatalf("격리 시험 네트워크 수: %d", len(networks))
		}
		for _, endpoint := range networks {
			must(active.engine.NetworkDisconnect(ctx, endpoint.NetworkID, client.NetworkDisconnectOptions{Container: targetID}))
			assertUnreachable(t, active, probeID, replica)
			if disconnected := onlyReplica(t, active, target, true); disconnected.Address != "" {
				t.Fatalf("단절된 복제본의 주소: %q", disconnected.Address)
			}
			secondary := nodes[1]
			action := must(runtime.NewDockerAction(target))
			rejected(t, secondary, action, "E-AGENT-003")
			volumes := must(secondary.engine.VolumeList(ctx, client.VolumeListOptions{}))
			if len(volumes.Items) != 0 {
				t.Fatal("단절 동안 다른 노드에 볼륨 생성")
			}
			must(active.engine.NetworkConnect(ctx, endpoint.NetworkID, client.NetworkConnectOptions{Container: targetID}))
		}
		replica = onlyReplica(t, active, target, true)
		assertHTTP(t, active, probeID, replica, body)
	}) {
		return
	}

	if !t.Run("network_loss", func(t *testing.T) {
		restore := must(labs[0].DropInboundTCP(ctx, targetID, replica.Port))
		t.Run("probe_times_out", func(t *testing.T) {
			assertUnreachable(t, active, probeID, replica)
		})
		check(t, restore(ctx))
		assertHTTP(t, active, probeID, replica, body)
	}) {
		return
	}

	if !t.Run("delayed_response", func(t *testing.T) {
		// Keep the interface attached and delay the application's response until the probe times out.
		must(active.engine.ContainerPause(ctx, targetID, client.ContainerPauseOptions{}))
		t.Run("probe_times_out", func(t *testing.T) {
			state := must(active.engine.ContainerInspect(ctx, targetID, client.ContainerInspectOptions{}))
			if !state.Container.State.Paused {
				t.Fatal("지연을 주입할 프로세스가 일시 정지되지 않음")
			}
			assertUnreachable(t, active, probeID, replica)
		})
		must(active.engine.ContainerUnpause(ctx, targetID, client.ContainerUnpauseOptions{}))
		assertHTTP(t, active, probeID, onlyReplica(t, active, target, true), body)
	}) {
		return
	}

	t.Run("process_exit", func(t *testing.T) {
		must(active.engine.ContainerKill(ctx, targetID, client.ContainerKillOptions{Signal: "SIGKILL"}))
		onlyReplica(t, active, target, false)
		assertUnreachable(t, active, probeID, replica)
		apply(t, active, target)
		assertHTTP(t, active, probeID, onlyReplica(t, active, target, true), body)
	})
}
