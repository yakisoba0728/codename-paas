//go:build linux && integration

package testkit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
)

const rootlessDinDImage = "docker.io/library/docker:29.10.1-dind-rootless@sha256:5e9c9ba41ba85de700f2b27e8fca05e85c05c68a5412ac7fd790b07fe039262f"

func RootlessDinD(t *testing.T, sharedDirectory string) (context.Context, string, *client.Client) {
	t.Helper()
	run := newLiveRun(t, "CODENAME_TEST_DIND")
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(sharedDirectory, "docker.sock")
	node, err := lab.start(testcontainers.ContainerRequest{
		Name: lab.name + "-rootless", Image: rootlessDinDImage,
		Cmd: []string{"dockerd", "--host=unix://" + socket}, Env: map[string]string{"DOCKER_TLS_CERTDIR": ""},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Privileged = true
			if profile := os.Getenv("CODENAME_TEST_ROOTLESS_APPARMOR"); profile != "" {
				config.SecurityOpt = []string{"apparmor=" + profile}
			}
			config.Mounts = []mount.Mount{
				{Type: mount.TypeBind, Source: sharedDirectory, Target: sharedDirectory},
				lab.anonymousVolume("/home/rootless/.local/share/docker"),
				lab.anonymousVolume("/var/lib/docker"),
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := client.New(client.WithHost("unix://" + socket))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	boot, cancel := context.WithTimeout(run.ctx, 15*time.Second)
	defer cancel()
	if err := waitReady(boot, func(ctx context.Context) error {
		info, err := engine.Info(ctx, client.InfoOptions{})
		if err != nil {
			return err
		}
		if !slices.Contains(info.Info.SecurityOptions, "name=rootless") {
			return errors.New("DinD daemon is not rootless")
		}
		return nil
	}); err != nil {
		state, stateErr := node.State(run.ctx)
		if stateErr == nil && !state.Running {
			t.Fatalf("rootless DinD가 준비되기 전에 종료됨(exit=%d): %v", state.ExitCode, err)
		}
		t.Fatalf("rootless DinD를 시작하지 못함: %v", err)
	}
	return run.ctx, socket, engine
}
