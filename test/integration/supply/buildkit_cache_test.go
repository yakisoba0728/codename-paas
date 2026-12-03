//go:build integration

package supply_test

import (
	"context"
	"crypto/rand"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/work"
)

func fixtureCacheScope() buildkit.CacheScope {
	return buildkit.CacheScope{
		Installation: work.ID{1}, Organization: work.ID{2}, Project: work.ID{3},
		Environment: work.ID{4}, TrustGeneration: 1,
	}
}

func cacheFixturePrefix(t *testing.T, docker dockerLab, base string) string {
	t.Helper()
	prefix := base + "-" + strings.ToLower(rand.Text()[:10]) + "-"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 30*time.Second)
		defer cancel()
		for _, volume := range strings.Fields(docker.must(t, ctx, "volume", "ls", "-q", "--filter=name="+prefix+"cache-")) {
			if strings.HasPrefix(volume, prefix+"cache-") {
				docker.must(t, ctx, "volume", "rm", volume)
			}
		}
	})
	return prefix
}

func TestBuildKitScopedCacheIsolationAndRetention(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 on a dedicated builder test host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	docker := newDockerLab(t)
	docker.ensureImage(t, ctx, buildkit.Image)
	docker.ensureImage(t, ctx, buildkit.NetworkImage)
	artifacts := t.TempDir()
	requireNoError(t, os.Chmod(artifacts, 0o700))
	prefix := cacheFixturePrefix(t, docker, "cn-cache")
	builder, err := buildkit.New(buildkit.Config{
		DockerPath: dockerPath, SocketPath: dockerSocket, ArtifactDir: artifacts, ResourcePrefix: prefix, CacheMaxMB: 32,
		Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")}},
	})
	requireNoError(t, err)
	input := docker.fixture(t, ctx)
	const cache = "RUN --mount=type=cache,id=shared-frontend-id,target=/cache "
	build := func(scope buildkit.CacheScope, command string) {
		t.Helper()
		writeDockerfile(t, input, dockerBase+cache+command+"\n")
		artifact, err := builder.Build(ctx, buildkit.Request{ContextDir: input, Trusted: true, CacheScope: scope})
		requireNoError(t, err)
		requireNoError(t, os.Remove(artifact.Path))
		if containers := docker.must(t, ctx, "container", "ls", "-aq", "--filter=name=^/"+prefix); containers != "" {
			t.Fatalf("build daemon or network anchor still exists: %s", containers)
		}
	}
	approved := fixtureCacheScope()
	otherProject, otherTrust := approved, approved
	otherProject.Project[0]++
	otherTrust.TrustGeneration++
	build(approved, `["/busybox", "sh", "-ec", "printf scope-proof > /cache/marker"]`)
	build(otherProject, `["/busybox", "test", "!", "-e", "/cache/marker"]`)
	build(otherTrust, `["/busybox", "test", "!", "-e", "/cache/marker"]`)
	build(otherProject, `["/busybox", "dd", "if=/dev/zero", "of=/cache/overflow", "bs=1M", "count=48"]`)
	build(otherProject, `["/busybox", "test", "!", "-e", "/cache/overflow"]`)
	build(approved, `["/busybox", "sh", "-ec", "test $(/busybox cat /cache/marker) = scope-proof"]`)
	t.Log("cache remained reusable in its approved scope, hidden from other project and trust scopes, and was reclaimed only in the scope exceeding its budget")
}
