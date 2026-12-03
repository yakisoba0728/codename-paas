//go:build integration

package testkit

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// RunGoTool invokes the current toolchain with the caller's fixed test-fixture argv.
func RunGoTool(ctx context.Context, directory string, env []string, args ...string) ([]byte, error) {
	tool, err := execargv.ApproveIntegrationFixture(execargv.Policy{
		Path: filepath.Join(runtime.GOROOT(), "bin", "go"), Directory: directory,
		Env: execargv.IntegrationFixtureEnv(os.Environ(), env), Timeout: 2 * time.Minute, MaxOutput: 16 << 20,
		AllowArgs: func(actual []string) bool { return slices.Equal(actual, args) },
	})
	if err != nil {
		return nil, err
	}
	_, wait, err := tool.Start(ctx, nil, nil, args...)
	if err != nil {
		return nil, err
	}
	result, err := wait()
	if err != nil {
		return result.Stderr, err
	}
	return result.Stdout, nil
}

// StartCPRole starts a fixture binary using one fixed role invocation.
func StartCPRole(ctx context.Context, binary, role string, env []string, trace *os.File) (
	*os.Process, func() (execargv.Result, error), error,
) {
	args := []string{"--role", role}
	tool, err := execargv.ApproveIntegrationFixture(execargv.Policy{
		Path: binary, Directory: filepath.Dir(binary), Env: execargv.IntegrationFixtureEnv(os.Environ(), env),
		Timeout: 5 * time.Minute, MaxOutput: 4 << 20,
		AllowArgs: func(actual []string) bool { return slices.Equal(actual, args) },
	})
	if err != nil {
		return nil, nil, err
	}
	if trace != nil {
		return tool.Start(ctx, nil, trace, args...)
	}
	return tool.Start(ctx, nil, nil, args...)
}
