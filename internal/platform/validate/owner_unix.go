//go:build unix

package validate

import (
	"os"
	"syscall"
)

func OwnedByRootOrUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || int64(stat.Uid) == int64(os.Geteuid()))
}

func OwnedByUser(info os.FileInfo) bool {
	return OwnedByUID(info, os.Geteuid())
}

func OwnedByUID(info os.FileInfo, uid int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(uid) && stat.Nlink == 1
}
