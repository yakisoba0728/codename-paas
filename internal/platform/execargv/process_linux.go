package execargv

import "syscall"

// processAttributes also kills the child when the caller dies, for example
// from SIGKILL or a closed terminal, so that no child outlives it. The signal
// follows the OS thread that started the child, which the Go runtime keeps
// alive unless a goroutine locked to it exits.
func processAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
