package buildkit

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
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

// recoverCache restarts BuildKit once after the prune that precedes a build
// failed, then prunes again. BuildKit commits a deletion mark on a cache record
// before it removes the record's data, and the first prune after an unclean
// stop can fail on a record that the stop left damaged. Daemon startup drops
// marked records, so the second prune runs on repaired metadata.
//
// The restart keeps the container: its user, limits, mounts, cache scope and
// network namespace stay as created. No build input other than the read-only
// context has reached the daemon yet, and secrets are mounted only after this
// point. The network filter is checked again before the daemon serves a prune.
func (session buildSession) recoverCache(ctx context.Context, filter networkFilters, cause error) error {
	if ctx.Err() != nil || errors.Is(cause, ErrIsolationHeld) {
		return cause
	}
	slog.WarnContext(ctx, "builder cache prune failed, restarting BuildKit once", "stderr", FailureDiagnostic(cause))
	stop, cancel := context.WithTimeout(ctx, commandTimeout)
	_, err := session.docker(stop, nil, "stop", "--time=10", session.name)
	cancel()
	if err != nil {
		return errors.Join(cause, sessionError("cache recovery stop", err))
	}
	if _, err := session.docker(ctx, nil, "start", session.name); err != nil {
		return errors.Join(cause, sessionError("cache recovery start", err))
	}
	if err := session.ready(ctx); err != nil {
		return errors.Join(cause, sessionError("cache recovery readiness", err))
	}
	if err := session.checkRunningIsolation(ctx, filter); err != nil {
		return errors.Join(cause, err)
	}
	if err := session.pruneCache(ctx); err != nil {
		return errors.Join(cause, err)
	}
	slog.InfoContext(ctx, "builder cache prune succeeded after BuildKit restart")
	return nil
}
