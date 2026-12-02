//go:build unix

package validate

import (
	"os"
	"syscall"
)

func OwnedByRootOrUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}
