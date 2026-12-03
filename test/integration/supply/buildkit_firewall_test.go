//go:build integration

package supply_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
)

func testAnchorRuleLoss(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request) {
	t.Helper()
	host := docker.must(t, ctx, "network", "inspect", "--format={{(index .IPAM.Config 0).Gateway}}", "bridge")
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		t.Fatalf("fixture requires a private Docker bridge gateway, got %q", host)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	reached := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
			close(reached)
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	command := fmt.Sprintf("while true; do /busybox timeout 1 /busybox nc -w 1 %s %s </dev/null; /busybox sleep 1; done", host, port)
	writeDockerfile(t, request.ContextDir, dockerBase+"RUN [\"/busybox\", \"sh\", \"-c\", "+strconv.Quote(command)+"]\n")
	buildCtx, cancel := context.WithCancel(ctx)
	finished := make(chan error, 1)
	defer func() {
		cancel()
		<-finished
	}()
	go func() {
		defer close(finished)
		artifact, err := builder.Build(buildCtx, request)
		if artifact.Path != "" {
			err = fmt.Errorf("unexpected artifact: %s", filepath.Base(artifact.Path))
		}
		finished <- err
	}()
	id := awaitFirewallProbe(t, ctx, docker, request.ContextDir, "/busybox sh -c "+command, finished)
	name := strings.TrimPrefix(docker.must(t, ctx, "container", "inspect", "--format={{.Name}}", id), "/")
	// Change only the disposable build's network namespace.
	docker.must(t, ctx, "container", "exec", name+"-net", "/usr/sbin/iptables", "-F", "OUTPUT")
	docker.must(t, ctx, "container", "exec", name+"-net", "/usr/sbin/iptables", "-P", "OUTPUT", "ACCEPT")
	select {
	case <-reached:
		t.Fatal("protected receiver reached after anchor filter loss")
	case err := <-finished:
		if !errors.Is(err, buildkit.ErrBuild) || errors.Is(err, buildkit.ErrCleanup) || !strings.Contains(err.Error(), "anchor network policy") {
			t.Fatalf("filter loss did not cancel and clean the build: %v", err)
		}
	case <-time.After(50 * time.Second):
		t.Fatal("build survived active firewall loss past the check interval")
	}
	if remaining := docker.must(t, ctx, "container", "ls", "-aq", "--filter=label=codename.build="+name); remaining != "" {
		t.Fatalf("build left containers after firewall loss: %s", remaining)
	}
	t.Log("anchor OUTPUT rules and default deny removed in isolation, protected receiver saw no connections, build canceled")
}

func awaitFirewallProbe(t *testing.T, ctx context.Context, docker dockerLab, input, command string, finished <-chan error) string {
	t.Helper()
	timeout := time.NewTimer(45 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-timeout.C:
			t.Fatal("firewall probe process did not start")
		case err := <-finished:
			t.Fatalf("build ended before firewall mutation: %v", err)
		case <-tick.C:
			if id := docker.runningProbe(t, ctx, input, command); id != "" {
				return id
			}
		}
	}
}
