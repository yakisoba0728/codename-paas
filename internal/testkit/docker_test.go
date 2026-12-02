//go:build integration

package testkit

import (
	"context"
	"testing"

	"github.com/moby/moby/client"
)

func TestDocker_CanceledProvisioning(t *testing.T) {
	var name string
	if !t.Run("cancel after volume creation", func(t *testing.T) {
		run := newLiveRun(t, "CODENAME_TEST_POSTGRES")
		lab, err := newDockerRun(run)
		if err != nil {
			t.Fatal(err)
		}
		name, err = lab.volume(run.name + "-cancel")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(lab.ctx)
		cancel()
		lab.ctx = ctx
		if _, err := lab.volume(run.name + "-unexpected"); err == nil {
			t.Fatal("canceled Docker provisioning succeeded")
		}
	}) || name == "" {
		return
	}
	docker, err := client.New(client.WithHost(localDocker))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = docker.Close() })
	filters := make(client.Filters).Add("name", name)
	volumes, err := docker.VolumeList(t.Context(), client.VolumeListOptions{Filters: filters})
	if err != nil || len(volumes.Items) != 0 {
		t.Fatalf("canceled trial volume remained after cleanup: %q (%v)", name, err)
	}
}
