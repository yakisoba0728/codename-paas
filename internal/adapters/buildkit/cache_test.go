package buildkit

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestCacheVolumeBindsApprovedScopeAndArchitecture(t *testing.T) {
	base := CacheScope{Installation: work.ID{1}, Organization: work.ID{2}, Project: work.ID{3}, Environment: work.ID{4}, TrustGeneration: 1}
	key := func(scope CacheScope, platform string) string {
		t.Helper()
		volume, err := scope.volume("test-", platform)
		if err != nil {
			t.Fatal(err)
		}
		return volume
	}
	name := key(base, "linux/amd64")
	if name != key(base, "linux/amd64") || name == key(base, "linux/arm64") {
		t.Fatal("cache identity did not reuse the same scope or separate architectures")
	}
	for _, change := range []func(*CacheScope){
		func(s *CacheScope) { s.Installation[1]++ },
		func(s *CacheScope) { s.Organization[1]++ },
		func(s *CacheScope) { s.Project[1]++ },
		func(s *CacheScope) { s.Environment[1]++ },
		func(s *CacheScope) { s.TrustGeneration++ },
	} {
		other := base
		change(&other)
		if key(other, "linux/amd64") == name {
			t.Fatal("distinct trust or project scope reused the cache")
		}
	}
}

// commandAfter returns the index of the first name after index from, or -1.
func commandAfter(commands []string, from int, name string) int {
	for i := from + 1; i < len(commands); i++ {
		if commands[i] == name {
			return i
		}
	}
	return -1
}

func countCommand(commands []string, name string) int {
	count := 0
	for _, command := range commands {
		if command == name {
			count++
		}
	}
	return count
}

func TestBuildRestartsBuildKitOnceWhenPruneBeforeBuildFails(t *testing.T) {
	fixture := &argvFixture{failAt: "prune", failTimes: 1, stderr: "error: failed to prune: damaged record\n"}
	builder, request := testBuild(t, fixture)
	material := secretvalue.New([]byte("canary"))
	t.Cleanup(material.Destroy)
	request.Secrets = map[string]secretvalue.Value{"fixture": material}
	artifact, err := builder.Build(t.Context(), request)
	if err != nil {
		t.Fatalf("build after one failed prune: %v, %v", err, fixture.commands)
	}
	if artifact.Digest != sha256.Sum256(manifest) || !fixture.removed || !fixture.networkRemoved {
		t.Fatalf("bad artifact or missing cleanup: %+v, %v", artifact, fixture.commands)
	}
	c := fixture.commands
	failed := commandAfter(c, -1, "prune")
	stop := commandAfter(c, failed, "stop")
	start := commandAfter(c, stop, "start")
	ready := commandAfter(c, start, "ready")
	filter := commandAfter(c, ready, "filter read")
	prune := commandAfter(c, filter, "prune")
	secret := commandAfter(c, prune, "secret")
	export := commandAfter(c, secret, "export")
	if failed < 0 || stop != failed+1 || start < 0 || ready < 0 || filter < 0 || prune < 0 || secret < 0 || export < 0 ||
		countCommand(c, "start") != 2 || countCommand(c, "prune") != 3 || countCommand(c, "secret") != 1 {
		t.Fatalf("recovery did not restart, recheck the filter and prune before the build input: %v", c)
	}
}

func TestBuildCacheRecoveryStopsAtOneRestart(t *testing.T) {
	fixture := &argvFixture{failAt: "prune", stderr: "error: failed to prune: damaged record\n"}
	builder, request := testBuild(t, fixture)
	material := secretvalue.New([]byte("canary"))
	t.Cleanup(material.Destroy)
	request.Secrets = map[string]secretvalue.Value{"fixture": material}
	artifact, err := builder.Build(t.Context(), request)
	if !errors.Is(err, ErrBuild) || !errors.Is(err, ErrBuildInterrupted) || artifact != (Artifact{}) {
		t.Fatalf("persistent prune failure = %+v, %v", artifact, err)
	}
	if got := FailureDiagnostic(err); !strings.Contains(got, "buildctl prune: error: failed to prune: damaged record") {
		t.Fatalf("diagnostic lost the first prune failure: %q", got)
	}
	c := fixture.commands
	if countCommand(c, "start") != 2 || countCommand(c, "prune") != 2 || slices.Contains(c, "secret") ||
		slices.Contains(c, "export") || !fixture.removed {
		t.Fatalf("recovery was not bounded to one restart before the build input: %v", c)
	}
}

func TestBuildCacheRecoveryHoldsWhenRestartedDaemonLosesFilter(t *testing.T) {
	fixture := &argvFixture{failAt: "prune", failTimes: 1, openOnRestart: true}
	builder, request := testBuild(t, fixture)
	material := secretvalue.New([]byte("canary"))
	t.Cleanup(material.Destroy)
	request.Secrets = map[string]secretvalue.Value{"fixture": material}
	artifact, err := builder.Build(t.Context(), request)
	if !errors.Is(err, ErrIsolationHeld) || artifact != (Artifact{}) {
		t.Fatalf("restart with an open filter = %+v, %v", artifact, err)
	}
	c := fixture.commands
	if countCommand(c, "prune") != 1 || slices.Contains(c, "secret") || slices.Contains(c, "export") || !fixture.removed {
		t.Fatalf("daemon served a prune or build input after the filter opened: %v", c)
	}
	if err := builder.CheckAdmission(t.Context()); !errors.Is(err, ErrIsolationHeld) {
		t.Fatalf("admission stayed open after the filter opened: %v", err)
	}
}
