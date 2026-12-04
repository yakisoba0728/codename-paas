//go:build unix

package validate

import (
	"errors"
	"os"
	"syscall"
)

const regularReadFlags = os.O_RDONLY | syscall.O_NONBLOCK

func OwnedByRootOrUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || int64(stat.Uid) == int64(os.Geteuid()))
}

// SingleLink reports whether no other directory entry names the file.
func SingleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}

func OwnedByUser(info os.FileInfo) bool {
	return OwnedByUID(info, os.Geteuid())
}

func OwnedByUID(info os.FileInfo, uid int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(uid) && stat.Nlink == 1
}

// OwnerIs reports whether the file metadata names the expected OS user.
func OwnerIs(info os.FileInfo, uid int64) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == uid
}

func OwnedByRoot(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

func OwnerAndGroupAre(info os.FileInfo, uid, gid int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(uid) && int64(stat.Gid) == int64(gid)
}

// IsPathShapeError reports invalid directory traversal or symlink resolution.
func IsPathShapeError(err error) bool {
	return errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)
}
