//go:build integration

package supply_test

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

const (
	dockerPath   = "/usr/bin/docker"
	dockerSocket = "/var/run/docker.sock"
	fixtureImage = "docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	dockerBase   = "FROM scratch\nCOPY busybox /busybox\nCOPY lib /lib\nCOPY lib /lib64\n"
)

type dockerLab struct {
	executable execargv.ApprovedExecutable
	config     string
}

func TestRootlessOCI(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 on a dedicated builder test host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	docker := newDockerLab(t)
	docker.ensureImage(t, ctx, buildkit.Image)
	artifactDir := t.TempDir()
	if err := os.Chmod(artifactDir, 0o700); err != nil {
		t.Fatal(err)
	}
	builder, err := buildkit.New(buildkit.Config{
		DockerPath: dockerPath, SocketPath: dockerSocket, ArtifactDir: artifactDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	input := docker.fixture(t, ctx)
	token := secretvalue.New([]byte("test-only"))
	t.Cleanup(token.Destroy)
	request := buildkit.Request{Trusted: true, ContextDir: input, Secrets: map[string]secretvalue.Value{"fixture": token}}

	t.Run("exports digest with secret mount and isolated network", func(t *testing.T) {
		testOCIExport(t, ctx, builder, request, artifactDir)
	})
	t.Run("fails closed without a required secret", func(t *testing.T) {
		writeDockerfile(t, input, dockerBase+`RUN --mount=type=secret,id=fixture,required=true ["/busybox", "true"]`+"\n")
		if _, err := builder.Build(ctx, buildkit.Request{Trusted: true, ContextDir: input}); !errors.Is(err, buildkit.ErrBuild) {
			t.Fatalf("required secret policy: %v", err)
		}
		assertEmpty(t, artifactDir)
	})
	t.Run("kills a running build and removes its volume", func(t *testing.T) {
		testCancelBuild(t, ctx, docker, builder, request)
		assertEmpty(t, artifactDir)
	})
}

func testOCIExport(t *testing.T, ctx context.Context, builder *buildkit.Builder, request buildkit.Request, artifactDir string) {
	t.Helper()
	proof := fmt.Sprintf("%x  /run/secrets/fixture\n", sha256.Sum256([]byte("test-only")))
	if err := os.WriteFile(filepath.Join(request.ContextDir, "proof"), []byte(proof), 0o644); err != nil {
		t.Fatal(err)
	}
	writeDockerfile(t, request.ContextDir, "# syntax=invalid.example/no-remote-frontend\n"+dockerBase+`COPY proof /proof
RUN --mount=type=secret,id=fixture,required=true ["/busybox", "sha256sum", "-c", "/proof"]
RUN ["/busybox", "test", "!", "-e", "/run/secrets/fixture"]
RUN ["/busybox", "awk", "NR > 2 && $1 != \"lo:\" {exit 1}", "/proc/net/dev"]
`)
	artifact, err := builder.Build(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + artifact.Digest.String()
	if expected := exportedDigest(t, artifact.Path); digest != expected {
		t.Fatalf("returned digest = %s, OCI index digest = %s", digest, expected)
	}
	t.Logf("OCI manifest: %s", digest)
	if err := os.Remove(artifact.Path); err != nil {
		t.Fatal(err)
	}
	assertEmpty(t, artifactDir)
}

func testCancelBuild(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request) {
	t.Helper()
	writeDockerfile(t, request.ContextDir, dockerBase+`RUN ["/busybox", "sleep", "120"]`+"\n")
	buildCtx, stop := context.WithCancel(ctx)
	finished := make(chan error, 1)
	go func() {
		_, err := builder.Build(buildCtx, request)
		finished <- err
	}()
	var completed bool
	defer func() {
		stop()
		if !completed {
			if err := <-finished; errors.Is(err, buildkit.ErrCleanup) {
				t.Error(err)
			}
		}
	}()
	deadline := time.After(45 * time.Second)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	var id string
	for id == "" {
		select {
		case err := <-finished:
			completed = true
			t.Fatalf("build ended before cancellation: %v", err)
		case <-deadline:
			t.Fatal("build step never started")
		case <-tick.C:
			id = docker.runningProbe(t, ctx, request.ContextDir)
		}
	}
	volume := docker.must(t, ctx, "container", "inspect", "--format={{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}}{{end}}{{end}}", id)
	if volume == "" {
		t.Fatal("expected BuildKit state volume")
	}
	stop()
	err := <-finished
	completed = true
	if !errors.Is(err, context.Canceled) || errors.Is(err, buildkit.ErrCleanup) {
		t.Fatalf("canceled build: %v", err)
	}
	if got := docker.must(t, ctx, "container", "ls", "-aq", "--filter=id="+id); got != "" {
		t.Fatalf("container survived cancellation: %s", got)
	}
	if got := docker.must(t, ctx, "volume", "ls", "-q", "--filter=name="+volume); got != "" {
		t.Fatalf("volume survived cancellation: %s", got)
	}
}

func newDockerLab(t *testing.T) dockerLab {
	t.Helper()
	config := t.TempDir()
	executable, err := execargv.Approve(execargv.Policy{
		Path: dockerPath, Directory: config, Timeout: 90 * time.Second, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool {
			return len(args) >= 4 && args[0] == "--host=unix://"+dockerSocket && args[1] == "--config="+config
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return dockerLab{executable: executable, config: config}
}

func (docker dockerLab) run(ctx context.Context, args ...string) (string, error) {
	result, err := docker.executable.Run(ctx, nil, append([]string{"--host=unix://" + dockerSocket, "--config=" + docker.config}, args...)...)
	return strings.TrimSpace(string(result.Stdout)), err
}

func (docker dockerLab) must(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	value, err := docker.run(ctx, args...)
	if err != nil {
		t.Fatalf("docker %v: %v", args, err)
	}
	return value
}

func (docker dockerLab) ensureImage(t *testing.T, ctx context.Context, image string) {
	t.Helper()
	if _, err := docker.run(ctx, "image", "inspect", "--format={{.ID}}", image); err != nil {
		docker.must(t, ctx, "image", "pull", image)
	}
}

func (docker dockerLab) fixture(t *testing.T, ctx context.Context) string {
	t.Helper()
	docker.ensureImage(t, ctx, fixtureImage)
	name := "cn-r4a-fixture-" + strings.ToLower(rand.Text())
	id := docker.must(t, ctx, "container", "create", "--name", name, "--pull=never", "--network=none", fixtureImage)
	t.Cleanup(func() { docker.must(t, context.WithoutCancel(ctx), "container", "rm", "--volumes", id) })
	input := t.TempDir()
	docker.must(t, ctx, "container", "cp", id+":/bin/busybox", filepath.Join(input, "busybox"))
	docker.must(t, ctx, "container", "cp", id+":/lib", filepath.Join(input, "lib"))
	return input
}

func (docker dockerLab) runningProbe(t *testing.T, ctx context.Context, input string) string {
	t.Helper()
	running := docker.must(t, ctx, "container", "ls", "-q", "--no-trunc", "--filter=name=^/cn-r4a-")
	for _, id := range strings.Fields(running) {
		mounted, err := docker.run(ctx, "container", "inspect",
			"--format={{range .Mounts}}{{if eq .Destination \"/context\"}}{{.Source}}{{end}}{{end}}", id)
		if err != nil || mounted != input {
			continue
		}
		processes, err := docker.run(ctx, "container", "top", id, "-eo", "pid,args")
		if err == nil && strings.Contains(processes, "/busybox sleep 120") {
			return id
		}
	}
	return ""
}

func exportedDigest(t *testing.T, path string) string {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	reader := tar.NewReader(file)
	for {
		header, err := reader.Next()
		if err != nil {
			t.Fatalf("read OCI index: %v", err)
		}
		if header.Name != "index.json" {
			continue
		}
		var index struct{ Manifests []struct{ Digest string } }
		if err := json.NewDecoder(reader).Decode(&index); err != nil || len(index.Manifests) != 1 {
			t.Fatalf("invalid OCI index: %+v, %v", index, err)
		}
		return index.Manifests[0].Digest
	}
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
