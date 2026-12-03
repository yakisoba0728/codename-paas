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

	// Serialize the check and bind with other servers using this directory.
	fd, err := syscall.Open(filepath.Dir(path), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	address := &net.UnixAddr{Name: path, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if errors.Is(err, syscall.EADDRINUSE) && removeStaleSocket(path, uid) {
		listener, err = net.ListenUnix("unix", address)
	}
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &operatorListener{UnixListener: listener, uid: uid}, nil
}

func removeStaleSocket(path string, uid int) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(owner.Uid) != int64(uid) {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: path}); !errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	current, err := os.Lstat(path)
	return err == nil && os.SameFile(info, current) && os.Remove(path) == nil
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
