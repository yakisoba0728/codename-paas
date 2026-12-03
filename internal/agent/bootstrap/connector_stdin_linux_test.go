//go:build linux

package bootstrap

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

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
