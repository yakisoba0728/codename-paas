//go:build integration

package testkit

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// RunGoTool invokes the current toolchain with the caller's fixed test-fixture argv.
func RunGoTool(ctx context.Context, directory string, env []string, args ...string) ([]byte, error) {
	scratch, err := os.MkdirTemp("", "cn-fixture-go-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	// Change module directory in the trusted Go tool, keeping the launcher
	// working directory private even for group-writable development trees.
	args = append([]string{"-C", directory}, args...)
	path, err := execargv.IntegrationGoPath()
	if err != nil {
		return nil, err
	}
	tool, err := execargv.ApproveIntegrationFixture(execargv.Policy{
		Path: path, Directory: scratch,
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
func StartCPRole(ctx context.Context, binary, role string, env []string, trace io.Writer) (
	*os.Process, func() (execargv.Result, error), error,
) {
	args := []string{"--role", role}
	roleEnv := execargv.IntegrationFixtureEnv(os.Environ(), env)
	if trace != nil {
		roleEnv = withoutCPRuntimeOverrides(roleEnv)
	}
	tool, err := execargv.ApproveIntegrationFixture(execargv.Policy{
		Path: binary, Directory: filepath.Dir(binary), Env: roleEnv,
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

// Match the installed roles' Go runtime defaults. The harness's CPU and GC
// settings may constrain the compiler and test runner, but not these roles.
func withoutCPRuntimeOverrides(env []string) []string {
	return slices.DeleteFunc(env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return name == "GOGC" || name == "GOMEMLIMIT" || name == "GOMAXPROCS"
	})
}
