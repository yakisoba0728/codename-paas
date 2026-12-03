//go:build unix

package validate

import (
	"os"
	"syscall"
)

const regularReadFlags = os.O_RDONLY | syscall.O_NONBLOCK

func OwnedByRootOrUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || int64(stat.Uid) == int64(os.Geteuid()))
}
