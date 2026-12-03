//go:build integration

package supply_test

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestRootlessOCI(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 on a dedicated builder test host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	artifactDir := t.TempDir()
	if err := os.Chmod(artifactDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	docker := func(t *testing.T, args ...string) string {
		t.Helper()
		command := exec.CommandContext(ctx, dockerPath,
			append([]string{"--host=unix:///var/run/docker.sock", "--config", configDir}, args...)...)
		raw, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v: %s", args, err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	if docker(t, "image", "ls", "--no-trunc", "--quiet", "moby/buildkit:v0.35.1-rootless") == "" {
		docker(t, "image", "pull", buildkit.Image)
	} else if !strings.Contains(docker(t, "image", "inspect", "--format={{json .RepoDigests}}", "moby/buildkit:v0.35.1-rootless"),
		strings.Split(buildkit.Image, "@")[1]) {
		docker(t, "image", "pull", buildkit.Image)
	}
	builder, err := buildkit.New(buildkit.Config{
		DockerPath: dockerPath, SocketPath: "/var/run/docker.sock", ArtifactDir: artifactDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	input := fixture(t, ctx)
	token := secretvalue.New([]byte("test-only"))
	t.Cleanup(token.Destroy)
	request := buildkit.Request{Trusted: true, ContextDir: input, Secrets: map[string]secretvalue.Value{"fixture": token}}

	t.Run("exports digest with secret mount and isolated network", func(t *testing.T) {
		writeDockerfile(t, input, `# syntax=invalid.example/no-remote-frontend
FROM scratch
COPY probe /probe
RUN --mount=type=secret,id=fixture,required=true ["/probe", "verify"]
RUN ["/probe", "absent"]
`)
		artifact, err := builder.Build(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		digest := hex.EncodeToString(artifact.Digest[:])
		info, err := os.Stat(artifact.Path)
		if err != nil || info.Size() == 0 || strings.Trim(digest, "0") == "" {
			t.Fatalf("digest=%s archive=%v error=%v", digest, info, err)
		}
		t.Logf("OCI manifest: sha256:%s", digest)
		if err := os.Remove(artifact.Path); err != nil {
			t.Fatal(err)
		}
		assertEmpty(t, artifactDir)
	})
	t.Run("fails closed without a required secret", func(t *testing.T) {
		writeDockerfile(t, input, "FROM scratch\nCOPY probe /probe\nRUN --mount=type=secret,id=fixture,required=true [\"/probe\", \"verify\"]\n")
		if _, err := builder.Build(ctx, buildkit.Request{Trusted: true, ContextDir: input}); !errors.Is(err, buildkit.ErrBuild) {
			t.Fatalf("required secret policy: %v", err)
		}
		assertEmpty(t, artifactDir)
	})
	t.Run("kills a running build and removes its volume", func(t *testing.T) {
		writeDockerfile(t, input, "FROM scratch\nCOPY probe /probe\nRUN [\"/probe\", \"block\"]\n")
		before := docker(t, "container", "ls", "-aq", "--no-trunc", "--filter=name=^/cn-r4a-")
		buildCtx, stop := context.WithCancel(ctx)
		finished := make(chan error, 1)
		go func() {
			_, err := builder.Build(buildCtx, request)
			finished <- err
		}()
		var earlyErr error
		var completed bool
		defer func() {
			stop()
			if !completed {
				<-finished
			}
		}()
		deadline := time.After(45 * time.Second)
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		var id string
		for id == "" {
			select {
			case earlyErr = <-finished:
				completed = true
				t.Fatalf("build ended before cancellation: %v", earlyErr)
			case <-deadline:
				t.Fatal("build step never started")
			case <-tick.C:
				running := docker(t, "container", "ls", "-q", "--no-trunc", "--filter=name=^/cn-r4a-")
				for _, candidate := range strings.Fields(running) {
					if strings.Contains(before, candidate) {
						continue
					}
					if strings.Contains(docker(t, "container", "top", candidate, "-eo", "pid,args"), "/probe block") {
						id = candidate
						break
					}
				}
			}
		}
		volume := docker(t, "container", "inspect", "--format={{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}}{{end}}{{end}}", id)
		if volume == "" {
			t.Fatal("expected BuildKit state volume")
		}
		stop()
		err := <-finished
		completed = true
		if !errors.Is(err, context.Canceled) || errors.Is(err, buildkit.ErrCleanup) {
			t.Fatalf("canceled build: %v", err)
		}
		if got := docker(t, "container", "ls", "-aq", "--filter=id="+id); got != "" {
			t.Fatalf("container survived cancellation: %s", got)
		}
		if got := docker(t, "volume", "ls", "-q", "--filter=name="+volume); got != "" {
			t.Fatalf("volume survived cancellation: %s", got)
		}
		assertEmpty(t, artifactDir)
	})
}

func fixture(t *testing.T, ctx context.Context) string {
	t.Helper()
	input := t.TempDir()
	source := filepath.Join(t.TempDir(), "probe.go")
	code := `package main
import ("net"; "os"; "time")
func main() {
	switch os.Args[1] {
	case "verify":
		data, err := os.ReadFile("/run/secrets/fixture")
		if err != nil || string(data) != "test-only" { os.Exit(1) }
		ifaces, err := net.Interfaces()
		if err != nil { os.Exit(2) }
		for _, iface := range ifaces {
			if iface.Flags & net.FlagLoopback == 0 { os.Exit(3) }
		}
	case "absent":
		if _, err := os.Stat("/run/secrets/fixture"); !os.IsNotExist(err) { os.Exit(4) }
	case "block":
		time.Sleep(2 * time.Minute)
	}
}
`
	if err := os.WriteFile(source, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(input, "probe"), source)
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v: %s", err, output)
	}
	return input
}

func writeDockerfile(t *testing.T, input, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(input, "Dockerfile"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		t.Fatalf("unexpected build artifacts: %v, err=%v", entries, err)
	}
}
