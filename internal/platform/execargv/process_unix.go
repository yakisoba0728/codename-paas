//go:build unix

package execargv

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureCancel(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}

// RunAs executes an approved native program as a non-root role from an installer.
func (executable ApprovedExecutable) RunAs(ctx context.Context, role syscall.Credential, args ...string) (Result, error) {
	if os.Geteuid() != 0 || role.Uid == 0 || role.Gid == 0 || role.NoSetGroups {
		return Result{}, ErrPolicy
	}
	for _, group := range role.Groups {
		if group == 0 {
			return Result{}, ErrPolicy
		}
	}
	return executable.run(ctx, nil, func(cmd *exec.Cmd) { cmd.SysProcAttr.Credential = &role }, args...)
}
