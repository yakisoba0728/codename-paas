package docker

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestOpenUnixSocket(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "d.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	input := testPlacement()
	for _, test := range []struct {
		name         string
		path         string
		installation work.ID
		want         error
	}{
		{"relative socket", "engine.sock", input.Docker.InstallationID, errcode.RUN002},
		{"missing socket", filepath.Join(dir, "missing.sock"), input.Docker.InstallationID, os.ErrNotExist},
		{"regular file", regular, input.Docker.InstallationID, errcode.RUN002},
		{"missing installation", socket, work.ID{}, errcode.RUN002},
		{"bound local socket", socket, input.Docker.InstallationID, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			executor, err := OpenUnixSocket(test.path, test.installation, input.Target)
			if !errors.Is(err, test.want) {
				t.Fatalf("Docker 소켓 조립 오류 = %v, 기대값 %v", err, test.want)
			}
			if test.want != nil {
				if executor != nil {
					t.Fatal("조립 실패 후 실행기가 반환됨")
				}
				return
			}
			if executor == nil || executor.target != input.Target || executor.installation != test.installation {
				t.Fatal("실행기에 등록 대상과 설치 ID가 결속되지 않음")
			}
			if err := executor.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
