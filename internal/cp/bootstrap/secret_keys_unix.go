//go:build unix

package bootstrap

import (
	"os"
	"syscall"
)

func openSecretKeyFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}

// lockKeyDirectory takes the key directory's lock without waiting; the lock
// ends when lock is closed.
func lockKeyDirectory(lock *os.File) error {
	return syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
