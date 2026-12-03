//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const connectorStageProbe = "connector-stage-probe"

// The agent stages a token by running its own binary, so the test binary
// answers the agent's helper command and a probe that drives the staging.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 {
		switch os.Args[1] {
		case connectorTokenCommand:
			os.Exit(Run(context.Background(), os.Args[1:], io.Discard))
		case connectorStageProbe:
			fmt.Print(probeConnectorStage(context.Background(), os.Args[2]))
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

const stagedConnectorToken = "synthetic-tunnel-token"

func probeConnectorStage(ctx context.Context, directory string) string {
	tunnel, version := work.ID{1}, work.ID{2}
	stage := func(directory string, version work.ID, token []byte) error {
		return stageConnectorToken(ctx, directory, tunnel, version, secretvalue.New(token))
	}
	open := filepath.Join(directory, "open")
	if err := errors.Join(os.Mkdir(open, 0o700), os.Chmod(open, 0o777)); err != nil {
		return err.Error()
	}
	switch {
	case stage(directory, version, []byte(stagedConnectorToken)) != nil:
		return "승인된 토큰을 적재하지 못함"
	case stage(directory, version, []byte(stagedConnectorToken)) != nil:
		return "같은 토큰의 재적재가 거부됨"
	case !errors.Is(stage(directory, version, []byte("other-token")), errcode.SECRET001):
		return "같은 버전의 다른 토큰이 거부되지 않음"
	case stage(directory, work.ID{3}, nil) == nil:
		return "빈 토큰이 거부되지 않음"
	case !errors.Is(stage(directory, work.ID{3}, make([]byte, 4097)), errcode.SECRET001):
		return "한도를 넘는 토큰이 거부되지 않음"
	case !errors.Is(stage(open, work.ID{3}, []byte(stagedConnectorToken)), errcode.SECRET001):
		return "누구나 쓸 수 있는 디렉터리에 토큰을 적재함"
	}
	return "staged"
}

// An installed agent lives where only its owner can write; the staging helper
// refuses any other binary, so the probe runs from such a copy of this test.
func TestStageConnectorTokenRunsInstalledAgent(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	install, err := os.MkdirTemp("", "cn-agent-install-")
	check(err)
	t.Cleanup(func() { _ = os.RemoveAll(install) })
	tokens, err := os.MkdirTemp("/dev/shm", "cn-connector-stage-")
	check(err)
	t.Cleanup(func() { _ = os.RemoveAll(tokens) })
	current, err := os.Executable()
	check(err)
	built, err := os.OpenRoot(filepath.Dir(current))
	check(err)
	t.Cleanup(func() { _ = built.Close() })
	binary, err := built.ReadFile(filepath.Base(current))
	check(err)
	agent := filepath.Join(install, "codename-agent")
	check(os.WriteFile(agent, binary, 0o700))
	args := []string{connectorStageProbe, tokens}
	program, err := execargv.Approve(execargv.Policy{Path: agent, Directory: install, Timeout: time.Minute, MaxOutput: 4096,
		AllowArgs: func(got []string) bool { return slices.Equal(got, args) }})
	check(err)
	result, err := program.Run(t.Context(), nil, args...)
	if err != nil || string(result.Stdout) != "staged" {
		t.Fatalf("설치된 에이전트의 토큰 적재: %s (%v)", result.Stdout, err)
	}
	root, err := os.OpenRoot(tokens)
	check(err)
	t.Cleanup(func() { _ = root.Close() })
	name := work.ID{1}.String() + "-" + work.ID{2}.String() + ".token"
	raw, err := root.ReadFile(name)
	info, statErr := root.Stat(name)
	if err != nil || statErr != nil || string(raw) != stagedConnectorToken || info.Mode().Perm() != 0o444 {
		t.Fatalf("도우미가 토큰 파일을 읽기 전용으로 만들지 못함: %v, %v", err, statErr)
	}
	entries, err := os.ReadDir(tokens)
	if err != nil || len(entries) != 2 {
		t.Fatalf("거부된 적재가 파일을 남김: %v, %v", entries, err)
	}
}

func TestConnectorTokenInputWritesOnlyPrivateTmpfs(t *testing.T) {
	directory, err := os.MkdirTemp("/dev/shm", "cn-connector-stdin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	tunnel, version := work.ID{1}, work.ID{2}
	args := []string{directory, tunnel.String(), version.String()}
	const token = "synthetic-tunnel-token"
	if err := connectorTokenInput(args, bytes.NewBufferString(token)); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	raw, err := root.ReadFile(tunnel.String() + "-" + version.String() + ".token")
	if err != nil || string(raw) != token {
		t.Fatalf("stdin에서 토큰 파일을 만들지 못함: %v", err)
	}
	if err := connectorTokenInput(args, bytes.NewBufferString("other-token")); !errors.Is(err, errcode.SECRET001) {
		t.Fatalf("기존 버전의 토큰 바꾸기가 거부되지 않음: %v", err)
	}
	if err := connectorTokenInput([]string{t.TempDir(), args[1], args[2]}, bytes.NewBufferString(token)); err == nil {
		t.Fatal("tmpfs 외의 디렉터리에 토큰을 쓰는 요청이 승인됨")
	}
}
