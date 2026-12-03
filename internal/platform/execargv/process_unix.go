//go:build unix

package execargv

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureCancel(command *exec.Cmd) {
	command.SysProcAttr = processAttributes()
	command.Cancel = func() error {
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
