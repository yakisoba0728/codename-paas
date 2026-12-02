//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

func run(ctx context.Context, n node, id string, stdin []byte, args ...string) (string, int, error) {
	exec, err := n.engine.ExecCreate(ctx, id, client.ExecCreateOptions{
		Cmd: args, AttachStdout: true, AttachStderr: true, AttachStdin: stdin != nil,
	})
	if err != nil {
		return "", -1, err
	}
	stream, err := n.engine.ExecAttach(ctx, exec.ID, client.ExecAttachOptions{})
	if err != nil {
		return "", -1, err
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.Conn.SetDeadline(deadline); err != nil {
			return "", -1, err
		}
	}
	if stdin != nil {
		if _, err := stream.Conn.Write(stdin); err != nil {
			return "", -1, err
		}
		if err := stream.CloseWrite(); err != nil {
			return "", -1, err
		}
	}
	var output bytes.Buffer
	if _, err := stdcopy.StdCopy(&output, &output, io.LimitReader(stream.Reader, 2048)); err != nil {
		return "", -1, err
	}
	result, err := n.engine.ExecInspect(ctx, exec.ID, client.ExecInspectOptions{})
	return output.String(), result.ExitCode, err
}

func assertHTTP(t *testing.T, n node, id string, item runtime.DockerReplica, body string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		got, code, err := wget(ctx, n, id, item)
		if err == nil && code == 0 && got == body {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("HTTP 응답 불일치: %q (exit=%d, err=%v)", got, code, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("HTTP 응답 대기 시간 초과")
}

func assertUnreachable(t *testing.T, n node, id string, item runtime.DockerReplica) {
	t.Helper()
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	got, code, err := wget(ctx, n, id, item)
	if err != nil || code == 0 {
		t.Fatalf("환경 사이 HTTP 격리 검사 실패: %q (exit=%d, err=%v)", got, code, err)
	}
}

func wget(ctx context.Context, n node, id string, item runtime.DockerReplica) (string, int, error) {
	addr := net.JoinHostPort(item.Address, strconv.Itoa(int(item.Port)))
	return run(ctx, n, id, nil, "/bin/busybox", "wget", "-T", "2", "-qO-", "http://"+addr+"/")
}

func updateVolume(t *testing.T, n node, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	output, code, err := run(ctx, n, id, []byte("redeploy-keeps-this\n"), "/bin/busybox", "tee", "/data/index.html")
	if err != nil || code != 0 {
		t.Fatalf("볼륨 쓰기 실패: %q (exit=%d, err=%v)", output, code, err)
	}
}
