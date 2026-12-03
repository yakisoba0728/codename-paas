//go:build linux

package cpipc

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func matchesPeer(conn *net.UnixConn, uid uint32) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var matched bool
	err = raw.Control(func(fd uintptr) {
		peer, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		matched = err == nil && peer.Uid == uid
	})
	return err == nil && matched
}

func ownedSocketDirectory(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o027 != 0 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(owner.Uid) != int64(os.Geteuid()) {
		return false
	}
	for parent := filepath.Dir(path); parent != path; parent = filepath.Dir(path) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return false
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 && int64(owner.Uid) != int64(os.Geteuid()) {
			return false
		}
		path = parent
	}
	return true
}
