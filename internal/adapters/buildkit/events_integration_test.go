//go:build linux && integration

package buildkit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

func TestBuilderEventsOnDockerUnixSocket(t *testing.T) {
	ctx, nodes := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-runbuild-", UnixSocket: true})
	node := nodes[0]
	fixture, err := node.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fixture.Close() }()
	docker, err := builderDockerClient(strings.TrimPrefix(fixture.DaemonHost(), "unix://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = docker.Close() }()

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	watch, stop := engineReloads(ctx, docker, time.Second)
	defer stop()
	seen := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- watch(ctx, func() {
			select {
			case seen <- struct{}{}:
			default:
			}
		})
	}()
	network, err := fixture.NetworkCreate(ctx, "cn-runbuild-events", client.NetworkCreateOptions{Driver: "bridge"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := fixture.NetworkRemove(cleanup, network.ID, client.NetworkRemoveOptions{}); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-seen:
	case err := <-done:
		t.Fatalf("Docker 소켓 이벤트 스트림 실패: %v", err)
	case <-ctx.Done():
		t.Fatal("Docker 네트워크 생성 이벤트를 받지 못함")
	}
}
