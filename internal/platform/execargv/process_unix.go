//go:build unix

package execargv

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"syscall"
)

func configureCancel(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Where the kernel offers it, the child also dies with the caller, for
	// example after SIGKILL or a closed terminal, so that no child outlives
	// it. The signal follows the OS thread that started the child, which the
	// Go runtime keeps alive unless a goroutine locked to it exits. The field
	// does not exist on every Unix, hence the lookup by name.
	if field := reflect.ValueOf(command.SysProcAttr).Elem().FieldByName("Pdeathsig"); field.IsValid() {
		field.Set(reflect.ValueOf(syscall.SIGKILL))
	}
	command.Cancel = func() error {
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}

// Role is the non-root OS account an installer runs an approved program as.
type Role struct {
	UID, GID uint32
	Groups   []uint32
}

// RunAs executes an approved native program as a non-root role from an installer.
func (executable ApprovedExecutable) RunAs(ctx context.Context, role Role, args ...string) (Result, error) {
	if os.Geteuid() != 0 || role.UID == 0 || role.GID == 0 || slices.Contains(role.Groups, 0) {
		return Result{}, ErrPolicy
	}
	credential := &syscall.Credential{Uid: role.UID, Gid: role.GID, Groups: role.Groups}
	return executable.run(ctx, nil, func(cmd *exec.Cmd) { cmd.SysProcAttr.Credential = credential }, args...)
}

// ExitedByKill reports whether an approved subprocess terminated with SIGKILL.
func ExitedByKill(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	return exit.String() == "signal: "+syscall.SIGKILL.String()
}
