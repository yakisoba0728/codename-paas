package bootstrap

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func Listen(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return nil, errors.New("bootstrap socket requires a clean absolute path")
	}
	uid := os.Geteuid()
	if err := socketDirectory(filepath.Dir(path), uid); err != nil {
		return nil, err
	}

	// An existing entry can belong to a live process or an operator. Leave it in place.
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &operatorListener{UnixListener: listener, uid: uid}, nil
}

func socketDirectory(path string, uid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int64(owner.Uid) != int64(uid) || info.Mode().Perm() != 0o700 {
		return errors.New("bootstrap socket requires an operator-owned directory with mode 0700")
	}
	for parent := filepath.Dir(path); parent != path; parent = filepath.Dir(path) {
		if err := trustedAncestor(parent, uid); err != nil {
			return err
		}
		path = parent
	}
	return nil
}

func trustedAncestor(path string, uid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || (owner.Uid != 0 && int64(owner.Uid) != int64(uid)) ||
		(info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return errors.New("bootstrap socket has an untrusted ancestor directory")
	}
	return nil
}

type operatorListener struct {
	*net.UnixListener
	uid int
}

func (l *operatorListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if peerIsOperator(conn, l.uid) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func peerIsOperator(conn *net.UnixConn, uid int) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	err = raw.Control(func(fd uintptr) {
		credentials, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		allowed = err == nil && int64(credentials.Uid) == int64(uid)
	})
	return err == nil && allowed
}
