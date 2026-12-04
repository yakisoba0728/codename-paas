//go:build integration

package testkit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moby/moby/client"
)

func TestDocker_CanceledProvisioning(t *testing.T) {
	var name, network string
	if !t.Run("cancel after network and volume creation", func(t *testing.T) {
		run := newLiveRun(t, "CODENAME_TEST_POSTGRES")
		lab, err := newDockerRun(run)
		if err != nil {
			t.Fatal(err)
		}
		network = run.name + "-cancel-net"
		if _, err := lab.client.NetworkCreate(lab.ctx, network, client.NetworkCreateOptions{Labels: lab.labels()}); err != nil {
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
	networks, err := docker.NetworkList(t.Context(), client.NetworkListOptions{Filters: make(client.Filters).Add("name", network)})
	if err != nil || len(networks.Items) != 0 {
		t.Fatalf("canceled trial network remained after cleanup: %q (%v)", network, err)
	}
}

func TestDockerCleanupRemovesNetworksWhenContainerListingFails(t *testing.T) {
	var removed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			http.Error(w, `{"message":"container listing unavailable"}`, http.StatusInternalServerError)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/networks"):
			_, _ = w.Write([]byte(`[{"Name":"cn-clean-net","Id":"owned","Labels":{"codename.example/test-run":"cn-clean"}},` +
				`{"Name":"other-net","Id":"foreign","Labels":{"codename.example/test-run":"cn-clean"}}]`))
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/networks/owned"):
			removed.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/volumes"):
			_, _ = w.Write([]byte(`{"Volumes":[]}`))
		default:
			t.Errorf("unexpected cleanup request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	docker, err := client.New(client.WithHost(server.URL), client.WithAPIVersion("1.57"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = docker.Close() })
	lab := dockerRun{liveRun: liveRun{name: "cn-clean"}, client: docker}
	filters := make(client.Filters).Add("label", runLabel+"=cn-clean")
	err = lab.removeResourcesOnce(t.Context(), filters)
	if err == nil || !strings.Contains(err.Error(), "container listing unavailable") || !removed.Load() {
		t.Fatalf("cleanup did not remove the owned network and retain the container error: removed=%t err=%v", removed.Load(), err)
	}
}
