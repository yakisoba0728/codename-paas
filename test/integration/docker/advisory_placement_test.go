//go:build integration

package docker_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

func TestDockerAdvisoryPlacements(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{
		Prefix: testkit.DinDRunPrefix(t, "advisory"), UnixSocket: true, Standalone: true,
	})
	n := newNode(t, ctx, labs[0], 0)
	digest := loadFixtureNodes(t, ctx, []node{n}, labs[0].ImageID)
	control := pinned(n, 0x90, 10, digest, 5, 1)
	apply(t, n, control)
	onlyReplica(t, n, control, true)
	before := readDockerAdvisoryState(n)

	for _, tc := range testkit.DockerAdvisoryPlacements {
		if gatewayShared(tc.Suite, tc.ID) {
			continue
		}
		t.Run(tc.Suite+"/"+tc.ID+"/v0.1 런타임", func(t *testing.T) {
			in := pinned(n, 0x90, 10, digest, 5, 1)
			seen := observe(t, n, control)
			tc.Change(&in, &seen)
			planned, err := n.planner.Plan(in, seen)
			if !errors.Is(err, tc.Want) || len(planned.Actions) != 0 {
				t.Fatalf("plan = %+v, %v; want %s and no actions", planned, err, tc.Want)
			}
			after := readDockerAdvisoryState(n)
			if !slices.Equal(before, after) {
				t.Fatal("rejected placement changed DinD containers, networks or volumes")
			}
			onlyReplica(t, n, control, true)
			t.Log(effectLine(before, after, "정상 볼륨 배치 유지, 거부 뒤 작업·컨테이너·네트워크·볼륨 변화 0"))
		})
	}
}

func readDockerAdvisoryState(n node) []string {
	var state []string
	for _, item := range must(n.engine.ContainerList(n.ctx, client.ContainerListOptions{All: true})).Items {
		state = append(state, "container "+item.ID+" "+string(item.State)+" "+item.ImageID)
	}
	for _, item := range must(n.engine.NetworkList(n.ctx, client.NetworkListOptions{})).Items {
		state = append(state, "network "+item.ID+" "+item.Name)
	}
	for _, item := range must(n.engine.VolumeList(n.ctx, client.VolumeListOptions{})).Items {
		state = append(state, "volume "+item.Name+" "+item.Mountpoint)
	}
	slices.Sort(state)
	return state
}
