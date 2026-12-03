package buildkit

import (
	"testing"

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
