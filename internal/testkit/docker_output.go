package testkit

import (
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

func DockerExecOutput(ctx context.Context, engine *client.Client, container string, args ...string) ([]byte, error) {
	exec, err := engine.ExecCreate(ctx, container, client.ExecCreateOptions{Cmd: args, AttachStdout: true, AttachStderr: true})
	if err != nil {
		return nil, err
	}
	stream, err := engine.ExecAttach(ctx, exec.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.Conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	var output bytes.Buffer
	if _, err := stdcopy.StdCopy(&output, io.Discard, io.LimitReader(stream.Reader, 1<<20)); err != nil {
		return nil, err
	}
	result, err := engine.ExecInspect(ctx, exec.ID, client.ExecInspectOptions{})
	if err == nil && (result.Running || result.ExitCode != 0) {
		err = errors.New("fixture container command failed")
	}
	return output.Bytes(), err
}
