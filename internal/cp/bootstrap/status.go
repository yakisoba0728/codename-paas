package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/cp/rest"
)

func runStatus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("codename-server status", flag.ContinueOnError)
	flags.SetOutput(stderr)
	socket := flags.String("socket", os.Getenv("CODENAME_BOOTSTRAP_SOCKET"), "로컬 부트스트랩 Unix 소켓")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil || flags.NArg() != 0 || *socket == "" {
		_, _ = fmt.Fprintln(stderr, "부트스트랩 소켓을 --socket 또는 CODENAME_BOOTSTRAP_SOCKET으로 지정하세요.")
		return 2
	}
	if !filepath.IsAbs(*socket) || filepath.Clean(*socket) != *socket {
		_, _ = fmt.Fprintln(stderr, "부트스트랩 소켓 경로가 올바르지 않습니다.")
		return 2
	}
	data, err := rest.ReadLocalStatus(ctx, *socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "로컬 설치 상태를 조회할 수 없습니다.")
		return 1
	}
	if _, err := stdout.Write(append(data, '\n')); err != nil {
		return 1
	}
	return 0
}
