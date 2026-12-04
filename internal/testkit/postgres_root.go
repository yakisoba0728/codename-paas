//go:build integration

package testkit

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

// PostgresRootProcess runs privileged fixture commands in the disposable database container.
type PostgresRootProcess struct {
	node testcontainers.Container
}

func PostgresWithRootProcess(t testing.TB) (context.Context, string, PostgresRootProcess) {
	t.Helper()
	ctx, dsn, node := PostgresContainer(t)
	return ctx, dsn, PostgresRootProcess{node}
}

func (p PostgresRootProcess) InstallTestBinary(ctx context.Context, path string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return p.node.CopyFileToContainer(ctx, executable, path, 0o700)
}

func (p PostgresRootProcess) InstallInput(ctx context.Context, data []byte, path string) error {
	return p.node.CopyToContainer(ctx, data, path, 0o400)
}

func (p PostgresRootProcess) Run(ctx context.Context, args, env []string) (int, []byte, error) {
	status, stream, err := p.node.Exec(ctx, args, tcexec.WithUser("0:0"), tcexec.Multiplexed(), tcexec.WithEnv(env))
	if err != nil {
		return status, nil, err
	}
	output, err := io.ReadAll(stream)
	return status, output, err
}
