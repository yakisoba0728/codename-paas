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
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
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
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	docker := newDockerLab(t)
	docker.ensureImage(t, ctx, buildkit.Image)
	docker.ensureImage(t, ctx, buildkit.NetworkImage)
	config := rootlessOCIConfig(t, docker)
	artifactDir := config.ArtifactDir
	builder, err := buildkit.New(config)
	requireNoError(t, err)
	input := docker.fixture(t, ctx)
	token := secretvalue.New([]byte("test-only"))
	t.Cleanup(token.Destroy)
	request := buildkit.Request{Trusted: true, ContextDir: input, CacheScope: fixtureCacheScope(), Secrets: map[string]secretvalue.Value{"fixture": token}}

	t.Run("exports digest with an ephemeral secret mount", func(t *testing.T) {
		testOCIExport(t, ctx, builder, request, artifactDir)
	})
	t.Run("rejects protected, special-use, and DNS-resolved private destinations", func(t *testing.T) {
		testBlockedEgress(t, ctx, docker, builder, request)
		assertEmpty(t, artifactDir)
	})
	t.Run("uses the public registry and package repository", func(t *testing.T) {
		writeDockerfile(t, input, "FROM "+fixtureImage+`
RUN wget -O /tmp/APKINDEX.tar.gz https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/APKINDEX.tar.gz && test -s /tmp/APKINDEX.tar.gz
`)
		artifact, err := builder.Build(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(artifact.Path); err != nil {
			t.Fatal(err)
		}
		t.Log("pulled a public base image in BuildKit and fetched Alpine package indexes in RUN")
	})
	t.Run("fails closed without a required secret", func(t *testing.T) {
		writeDockerfile(t, input, dockerBase+`RUN --mount=type=secret,id=fixture,required=true ["/busybox", "true"]`+"\n")
		withoutSecret := request
		withoutSecret.Secrets = nil
		if _, err := builder.Build(ctx, withoutSecret); !errors.Is(err, buildkit.ErrBuild) {
			t.Fatalf("required secret policy: %v", err)
		}
		assertEmpty(t, artifactDir)
	})
	t.Run("kills a running build and releases its state volume", func(t *testing.T) {
		testCancelBuild(t, ctx, docker, builder, request, false)
		assertEmpty(t, artifactDir)
	})
	t.Run("rejects anchor firewall writes from a build step", func(t *testing.T) {
		writeDockerfile(t, input, "FROM "+buildkit.NetworkImage+`
RUN set -eu; if output=$(iptables -N CN_RUN_TEST 2>&1); then iptables -X CN_RUN_TEST; exit 1; fi; \
    printf '%s' "$output" | grep -Ei 'permission denied|operation not permitted'
`)
		artifact, err := builder.Build(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(artifact.Path); err != nil {
			t.Fatal(err)
		}
	})
	// Each fault holds its builder and persists the hold in its artifact directory.
	runIsolationFault := func(name string, inject func(*testing.T, context.Context, dockerLab, *buildkit.Builder, buildkit.Request)) {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			config := rootlessOCIConfig(t, docker)
			builder, err := buildkit.New(config)
			requireNoError(t, err)
			faultRequest := request
			faultRequest.ContextDir = docker.fixture(t, ctx)
			inject(t, ctx, docker, builder, faultRequest)
			assertIsolationHeld(t, ctx, config)
		})
	}
	runIsolationFault("blocks and cancels on anchor rule loss during RUN", func(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request) {
		testBuildRuleLoss(t, ctx, docker, builder, request, false)
	})
	runIsolationFault("blocks and cancels on host rule loss during RUN", func(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request) {
		testBuildRuleLoss(t, ctx, docker, builder, request, true)
	})
	runIsolationFault("cancels an in-progress registry pull when anchor rules disappear", testPullAnchorLoss)
	runIsolationFault("cancels the export when the network namespace anchor stops", func(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request) {
		testCancelBuild(t, ctx, docker, builder, request, true)
	})
}

func rootlessOCIConfig(t *testing.T, docker dockerLab) buildkit.Config {
	t.Helper()
	artifactDir := t.TempDir()
	requireNoError(t, os.Chmod(artifactDir, 0o700))
	return buildkit.Config{
		DockerPath: dockerPath, SocketPath: dockerSocket, ArtifactDir: artifactDir,
		ResourcePrefix: cacheFixturePrefix(t, docker, "cn-r4a"),
		Egress: buildkit.EgressConfig{
			DNS: netip.MustParseAddr("1.1.1.1"),
			Protected: []netip.Prefix{
				netip.MustParsePrefix("1.0.0.1/32"),
				netip.MustParsePrefix("8.8.8.8/32"),
				netip.MustParsePrefix("9.9.9.9/32"),
			},
		},
	}
}

func assertIsolationHeld(t *testing.T, ctx context.Context, config buildkit.Config) {
	t.Helper()
	const marker = ".isolation-held"
	info, err := os.Lstat(filepath.Join(config.ArtifactDir, marker))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected a persisted isolation hold marker, got %v, err=%v", info, err)
	}
	entries, err := os.ReadDir(config.ArtifactDir)
	requireNoError(t, err)
	for _, entry := range entries {
		if entry.Name() != marker {
			t.Errorf("unexpected build artifact after isolation loss: %s", entry.Name())
		}
	}
	restarted, err := buildkit.New(config)
	requireNoError(t, err)
	if err := restarted.CheckAdmission(ctx); !errors.Is(err, buildkit.ErrIsolationHeld) {
		t.Fatalf("isolation hold did not survive builder recreation: %v", err)
	}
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

func testBlockedEgress(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request) {
	t.Helper()
	writeDockerfile(t, request.ContextDir, "FROM "+fixtureImage+`
RUN set -eu; nslookup 192-168-10-1.sslip.io. | grep -F 192.168.10.1; \
    for ip in 1.0.0.1 8.8.8.8 9.9.9.9 169.254.169.254 168.63.129.16 10.0.0.1 172.16.0.1 100.100.100.200 192-168-10-1.sslip.io.; do \
        if timeout 2 nc -w 1 "$ip" 80 </dev/null; then exit 1; fi; \
    done; exec sleep 10
`)
	buildCtx, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	var done bool
	defer func() {
		cancel()
		if !done {
			if err := <-result; errors.Is(err, buildkit.ErrCleanup) {
				t.Error(err)
			}
		}
	}()
	go func() {
		artifact, err := builder.Build(buildCtx, request)
		if err == nil {
			err = os.Remove(artifact.Path)
		}
		result <- err
	}()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(3 * time.Minute)
	for {
		select {
		case err := <-result:
			done = true
			t.Fatalf("build ended before deny counters could be checked: %v", err)
		case <-deadline:
			t.Fatal("build never completed the denied connection probes")
		case <-tick.C:
			id := docker.runningProbe(t, ctx, request.ContextDir, "sleep 10")
			if id == "" {
				continue
			}
			name := strings.TrimPrefix(docker.must(t, ctx, "container", "inspect", "--format={{.Name}}", id), "/")
			counters := docker.must(t, ctx, "container", "exec", name+"-net", "/usr/sbin/iptables-save", "-c", "-t", "filter")
			assertBlockedPackets(t, counters)
			done = true
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			return
		}
	}
}

func assertBlockedPackets(t *testing.T, counters string) {
	t.Helper()
	for _, prefix := range []string{
		"1.0.0.1/32", "8.8.8.8/32", "9.9.9.9/32", "169.254.0.0/16", "168.63.129.16/32",
		"10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10", "192.168.0.0/16",
	} {
		var packets int
		for _, line := range strings.Split(counters, "\n") {
			count, rule, _ := strings.Cut(line, "] ")
			if rule == "-A OUTPUT -d "+prefix+" -j REJECT --reject-with icmp-port-unreachable" {
				hits, _, _ := strings.Cut(strings.TrimPrefix(count, "["), ":")
				packets, _ = strconv.Atoi(hits)
			}
		}
		if packets == 0 {
			t.Errorf("no packets rejected for %s", prefix)
		}
	}
	if t.Failed() {
		t.Log(counters)
		return
	}
	t.Log("firewall rejected all protected and special-use IPv4 probes, including a DNS answer in 192.168.0.0/16")
}

func testCancelBuild(t *testing.T, ctx context.Context, docker dockerLab, builder *buildkit.Builder, request buildkit.Request, stopNetwork bool) {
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
			id = docker.runningProbe(t, ctx, request.ContextDir, "/busybox sleep 120")
		}
	}
	volume := docker.must(t, ctx, "container", "inspect", "--format={{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}}{{end}}{{end}}", id)
	if volume == "" {
		t.Fatal("expected BuildKit state volume")
	}
	want := context.Canceled
	if stopNetwork {
		name := strings.TrimPrefix(docker.must(t, ctx, "container", "inspect", "--format={{.Name}}", id), "/")
		docker.must(t, ctx, "container", "stop", "--time=0", name+"-net")
		want = buildkit.ErrBuild
	} else {
		stop()
	}
	select {
	case err := <-finished:
		completed = true
		if !errors.Is(err, want) || errors.Is(err, buildkit.ErrCleanup) {
			t.Fatalf("canceled build: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("build continued after cancellation")
	}
	if got := docker.must(t, ctx, "container", "ls", "-aq", "--filter=id="+id); got != "" {
		t.Fatalf("container survived cancellation: %s", got)
	}
	if got := docker.must(t, ctx, "container", "ls", "-aq", "--filter=volume="+volume); got != "" {
		t.Fatalf("container still holds the scoped state after cancellation: %s", got)
	}
}

func newDockerLab(t *testing.T) dockerLab {
	t.Helper()
	config := t.TempDir()
	if err := os.Chmod(config, 0o700); err != nil {
		t.Fatal(err)
	}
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

func (docker dockerLab) runningProbe(t *testing.T, ctx context.Context, input, command string) string {
	t.Helper()
	running := docker.must(t, ctx, "container", "ls", "-q", "--no-trunc", "--filter=name=^/cn-r4a-")
	for _, id := range strings.Fields(running) {
		mounted, err := docker.run(ctx, "container", "inspect",
			"--format={{range .Mounts}}{{if eq .Destination \"/context\"}}{{.Source}}{{end}}{{end}}", id)
		if err != nil || mounted != input {
			continue
		}
		processes, err := docker.run(ctx, "container", "top", id, "-eo", "pid,args")
		if err == nil {
			for _, line := range strings.Split(processes, "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && strings.Join(fields[1:], " ") == command {
					return id
				}
			}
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
