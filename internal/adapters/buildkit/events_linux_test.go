//go:build linux

package buildkit

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

// fakeEngine serves the Docker API on a Unix socket with the given events handler.
func fakeEngine(t *testing.T, events http.HandlerFunc) *client.Client {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_ping") {
			w.Header().Set("Api-Version", client.MaxAPIVersion)
			return
		}
		events(w, r)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	docker, err := client.New(client.WithHost("unix://" + socket))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = docker.Close() })
	return docker
}

func TestBuilderLosesASilentEngineSubscription(t *testing.T) {
	docker := fakeEngine(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	started := time.Now()
	watch, release := engineReloads(t.Context(), docker, 50*time.Millisecond)
	defer release()
	err := watch(t.Context(), func() { t.Error("a silent engine reported a reload") })
	if !errors.Is(err, errEngineSilent) || time.Since(started) > 10*time.Second {
		t.Fatalf("silent engine subscription ended with %v after %s", err, time.Since(started))
	}
}

func TestBuilderKeepsAnAnsweredEngineSubscription(t *testing.T) {
	const patience = 50 * time.Millisecond
	docker := fakeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Type":"daemon","Action":"reload"}` + "\n"))
		w.(http.Flusher).Flush()
		// The second reload arrives only after the answer deadline has passed.
		select {
		case <-time.After(3 * patience):
			_, _ = w.Write([]byte(`{"Type":"daemon","Action":"reload"}` + "\n"))
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
		<-r.Context().Done()
	})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	watch, release := engineReloads(ctx, docker, patience)
	defer release()
	reloads := 0
	err := watch(ctx, func() {
		if reloads++; reloads == 2 {
			stop()
		}
	})
	if !errors.Is(err, context.Canceled) || errors.Is(err, errEngineSilent) || reloads != 2 {
		t.Fatalf("answered engine subscription ended with %v after %d reloads", err, reloads)
	}
}

func TestBuilderSelectsDockerReloadSignals(t *testing.T) {
	for _, test := range []struct {
		kind    events.Type
		action  events.Action
		network string
		want    bool
	}{
		{"daemon", "reload", "", true},
		{"daemon", "shutdown", "", false},
		{"network", "create", "builder-net", true},
		{"network", "connect", "builder-net", true},
		{"network", "disconnect", "builder-net", true},
		{"network", "destroy", "builder-net", true},
		{"network", "remove", "builder-net", true},
		{"network", "connect", "host", true},
		{"network", "disconnect", "host", true},
		{"container", "start", "builder-net", false},
	} {
		message := events.Message{Type: test.kind, Action: test.action, Actor: events.Actor{Attributes: map[string]string{"name": test.network}}}
		if got := dockerReloadEvent(message, map[string]bool{}); got != test.want {
			t.Errorf("%+v: reload=%t", test, got)
		}
	}
}

func TestBuilderIgnoresOnlyItsHostFirewallHelperAttachment(t *testing.T) {
	helpers := make(map[string]bool)
	dockerReloadEvent(events.Message{Type: "container", Action: "create",
		Actor: events.Actor{ID: "firewall-helper", Attributes: map[string]string{firewallHelperLabel: "true"}}}, helpers)
	attached := events.Message{Type: "network", Action: "connect",
		Actor: events.Actor{Attributes: map[string]string{"name": "host", "container": "firewall-helper"}}}
	if dockerReloadEvent(attached, helpers) {
		t.Fatal("자기 필터 조회가 재검증을 다시 트리거함")
	}
	attached.Actor.Attributes["name"] = "build-network"
	if !dockerReloadEvent(attached, helpers) {
		t.Fatal("the helper's non-host network event was discarded")
	}
	attached.Actor.Attributes["name"] = "host"
	attached.Actor.Attributes["container"] = "different-container"
	if !dockerReloadEvent(attached, helpers) {
		t.Fatal("다른 컨테이너의 호스트 네트워크 이벤트 유실")
	}
}
