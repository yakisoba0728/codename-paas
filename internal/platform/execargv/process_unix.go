//go:build unix

package execargv

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"slices"
	"syscall"
)

// RunContainerWorkload starts the selected image's original command inside the
// already restricted container. Docker's init reaps descendants, while this
// wrapper receives and relays the workload's signals.
func RunContainerWorkload(ctx context.Context, argv, env []string) (int, error) {
	if os.Getppid() != 1 || os.Geteuid() == 0 || len(argv) == 0 || argv[0] == "" || ctx.Err() != nil {
		return 2, ErrPolicy
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return 2, ErrPolicy
	}
	command := (ApprovedExecutable{path: path}).command(context.WithoutCancel(ctx), argv[1:])
	command.Args[0] = argv[0]
	command.Env, command.Stdout, command.Stderr = env, os.Stdout, os.Stderr
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(signals)
	if err := command.Start(); err != nil {
		return 2, ErrRun
	}
	command.Env = nil
	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	for {
		select {
		case received := <-signals:
			_ = command.Process.Signal(received)
		case err := <-wait:
			if err == nil {
				return 0, nil
			}
			if code := command.ProcessState.ExitCode(); code >= 0 {
				return code, nil
			}
			return 1, nil
		}
	}
}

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
