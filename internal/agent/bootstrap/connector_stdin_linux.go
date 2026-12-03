//go:build linux

package bootstrap

import (
	"context"
	"io"
	"os"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

type connectorTokenStage func(context.Context, string, work.ID, work.ID, secretvalue.Value) error

func stageConnectorToken(ctx context.Context, directory string, tunnel, version work.ID, token secretvalue.Value) error {
	path, err := os.Executable()
	if err != nil {
		return errcode.SECRET001
	}
	args := []string{connectorTokenCommand, directory, tunnel.String(), version.String()}
	program, err := execargv.Approve(execargv.Policy{
		Path: path, Directory: directory, Timeout: 2 * time.Second, MaxOutput: 1024,
		AllowArgs: func(got []string) bool { return slices.Equal(got, args) },
	})
	if err != nil {
		return errcode.SECRET001
	}
	return token.Reveal(func(raw []byte) error {
		if len(raw) == 0 || len(raw) > 4096 {
			return errcode.SECRET001
		}
		if _, err := program.Run(ctx, raw, args...); err != nil {
			return errcode.SECRET001
		}
		return nil
	})
}

func connectorTokenInput(args []string, stdin io.Reader) error {
	if len(args) != 3 || stdin == nil {
		return errcode.SECRET001
	}
	tunnel, tunnelErr := work.ParseID(args[1])
	version, versionErr := work.ParseID(args[2])
	if tunnelErr != nil || versionErr != nil {
		return errcode.SECRET001
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, 4097))
	defer clear(raw)
	if err != nil {
		return errcode.SECRET001
	}
	return docker.StageConnectorToken(args[0], tunnel, version, raw)
}
