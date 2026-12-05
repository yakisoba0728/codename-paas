//go:build linux && integration

package buildkit

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
)

// failFirstPrune stands in for the first post-crash prune that BuildKit refuses.
// Every other command, the restart included, runs on the real engine.
type failFirstPrune struct {
	next     argvRunner
	mu       sync.Mutex
	injected bool
	commands []string
}

func (r *failFirstPrune) Run(ctx context.Context, stdin []byte, args ...string) (execargv.Result, error) {
	r.mu.Lock()
	name := strings.Join(args[3:min(5, len(args))], " ")
	if len(args) > 7 && args[4] == "exec" && args[6] == "buildctl" {
		name = "buildctl " + args[7]
	}
	r.commands = append(r.commands, name)
	inject := name == "buildctl prune" && !r.injected
	r.injected = r.injected || inject
	r.mu.Unlock()
	if inject {
		return execargv.Result{Stderr: []byte("error: injected prune failure\n")}, errors.New("exit status 1")
	}
	return r.next.Run(ctx, stdin, args...)
}

// dockerInspector runs Docker CLI commands that the test uses outside the builder's own policy.
func dockerInspector(t *testing.T) func(context.Context, ...string) (string, error) {
	t.Helper()
	config := t.TempDir()
	if err := os.Chmod(config, 0o700); err != nil {
		t.Fatal(err)
	}
	inspector, err := execargv.Approve(execargv.Policy{Path: "/usr/bin/docker", Directory: config, Timeout: 30 * time.Second, MaxOutput: 1 << 16,
		AllowArgs: func(args []string) bool { return len(args) >= 3 && args[0] == "--config="+config }})
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, args ...string) (string, error) {
		result, err := inspector.Run(ctx, nil, append([]string{"--config=" + config}, args...)...)
		return strings.TrimSpace(string(result.Stdout)), err
	}
}

func TestBuildKitRestartAfterFailedPruneOnDocker(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 on a dedicated builder test host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	artifacts := t.TempDir()
	if err := os.Chmod(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	prefix := "cn-prune-" + strings.ToLower(rand.Text()[:8]) + "-"
	builder, err := New(Config{
		DockerPath: "/usr/bin/docker", SocketPath: "/var/run/docker.sock", ArtifactDir: artifacts, ResourcePrefix: prefix, CacheMaxMB: 32,
		Egress: EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := &failFirstPrune{next: builder.docker}
	builder.docker = runner
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "Dockerfile"), []byte("FROM scratch\nCOPY Dockerfile /proof\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scope := CacheScope{Installation: work.ID{1}, Organization: work.ID{2}, Project: work.ID{3}, Environment: work.ID{4}, TrustGeneration: 1}
	volume, err := scope.volume(prefix, "")
	if err != nil {
		t.Fatal(err)
	}
	docker := dockerInspector(t)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer stop()
		if _, err := docker(cleanup, "volume", "rm", "--force", volume); err != nil {
			t.Errorf("remove cache volume: %v", err)
		}
	})

	artifact, err := builder.Build(ctx, Request{ContextDir: input, Trusted: true, CacheScope: scope})
	if err != nil {
		t.Fatalf("build after one failed prune: %v\n%s\ncommands: %v", err, FailureDiagnostic(err), runner.commands)
	}
	if err := os.Remove(artifact.Path); err != nil {
		t.Fatal(err)
	}
	count := func(name string) int { return countCommand(runner.commands, name) }
	// One restart: two starts and the recovery stop besides the final one, and one real prune on each side of the export.
	if count("container start") != 2 || count("container stop") != 2 || count("buildctl prune") != 3 {
		t.Fatalf("BuildKit was not restarted once before the build: %v", runner.commands)
	}
	left, err := docker(ctx, "container", "ls", "--all", "--quiet", "--filter", "label=codename.build")
	if err != nil || left != "" {
		t.Fatalf("build containers left behind: %q, %v", left, err)
	}
	t.Log("restarted rootless BuildKit in the same container rejoined the filtered network, pruned and built")
}
