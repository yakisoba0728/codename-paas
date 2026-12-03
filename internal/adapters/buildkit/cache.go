package buildkit

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"

	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	cacheRoot         = "/home/user/.local/share/buildkit"
	defaultCacheMaxMB = 2048
)

// CacheScope comes from the approved job. Environment and trust generation
// separate trust boundaries within a project.
type CacheScope struct {
	Installation, Organization, Project, Environment work.ID
	TrustGeneration                                  work.Generation
}

func (scope CacheScope) volume(prefix, platform string) (string, error) {
	if scope.Installation == (work.ID{}) || scope.Organization == (work.ID{}) ||
		scope.Project == (work.ID{}) || scope.Environment == (work.ID{}) || scope.TrustGeneration == 0 {
		return "", ErrInput
	}
	if platform == "" {
		platform = "linux/" + runtime.GOARCH
	}
	key := fmt.Sprintf("codename/build-cache/v1/%s/%s/%s/%s/%d/%s",
		scope.Installation, scope.Organization, scope.Project, scope.Environment, scope.TrustGeneration, platform)
	return fmt.Sprintf("%scache-%x", prefix, sha256.Sum256([]byte(key))), nil
}

func (session buildSession) pruneCache(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	_, err := session.docker(ctx, nil, "exec", session.name, "buildctl", "prune", "--all",
		fmt.Sprintf("--keep-storage=%d", session.builder.cacheMaxMB))
	if err != nil {
		return errors.Join(ErrBuildInterrupted, sessionError("prune scoped cache", err))
	}
	return nil
}
