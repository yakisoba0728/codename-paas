package execargv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
)

var (
	ErrPolicy   = errors.New("invalid executable policy")
	ErrPolicyIO = errors.New("executable policy file I/O failed")
	ErrArgs     = errors.New("arguments rejected by executable policy")
	ErrInput    = errors.New("process input exceeded limit")
	ErrOutput   = errors.New("process exceeded output limit")
	ErrRun      = errors.New("process execution failed")
)

// Policy is fixed by the adapter at startup. AllowArgs validates the program's
// option syntax and positional operands, and receives its own copy.
type Policy struct {
	Path      string
	Directory string
	Env       []string
	Timeout   time.Duration
	MaxOutput int
	AllowArgs func([]string) bool
}

// ApprovedExecutable binds a trusted program to a fixed execution policy.
type ApprovedExecutable struct {
	path      string
	program   os.FileInfo
	directory os.FileInfo
	policy    Policy
}

// Approve accepts paths from trusted product wiring. It rejects shell entry
// points, including script files, before creating an execution handle.
func Approve(policy Policy) (ApprovedExecutable, error) {
	return approve(policy, validEnv)
}

func approve(policy Policy, validEnvironment func([]string) bool) (ApprovedExecutable, error) {
	if policy.Timeout <= 0 || policy.MaxOutput <= 0 || policy.MaxOutput > 16<<20 ||
		policy.AllowArgs == nil || !absolute(policy.Path) || !absolute(policy.Directory) {
		return ApprovedExecutable{}, ErrPolicy
	}
	path, program, err := approvedProgram(policy.Path)
	if err != nil {
		return ApprovedExecutable{}, err
	}
	if !validEnvironment(policy.Env) {
		return ApprovedExecutable{}, ErrPolicy
	}
	directory, err := filepath.EvalSymlinks(policy.Directory)
	if err != nil {
		return ApprovedExecutable{}, policyFileError(err)
	}
	workingDir, err := trustedDirectory(directory)
	if err != nil {
		return ApprovedExecutable{}, err
	}
	policy.Directory = directory
	policy.Env = slices.Clone(policy.Env)
	return ApprovedExecutable{path: path, program: program, directory: workingDir, policy: policy}, nil
}

func absolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && validate.Text(path, 4096) == nil
}

func approvedProgram(path string) (string, os.FileInfo, error) {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", nil, policyFileError(err)
	}
	program, err := os.Lstat(path)
	if err != nil {
		return "", nil, policyFileError(err)
	}
	if _, err := trustedDirectory(filepath.Dir(path)); err != nil {
		return "", nil, err
	}
	if err := checkNativeExecutable(path, program); err != nil {
		return "", nil, err
	}
	return path, program, nil
}

func policyFileError(err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrInvalid) ||
		validate.IsPathShapeError(err) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrPolicy
	}
	return errors.Join(ErrPolicy, ErrPolicyIO)
}

// TrustedDirectory reports whether only root or the current user can replace
// entries on the path. A sticky ancestor such as /tmp protects the next entry.
func TrustedDirectory(path string) bool {
	_, err := trustedDirectory(path)
	return err == nil
}

func trustedDirectory(path string) (os.FileInfo, error) {
	var leaf os.FileInfo
	for directory := path; ; directory = filepath.Dir(directory) {
		info, err := os.Lstat(directory)
		if err != nil {
			return nil, policyFileError(err)
		}
		if !info.IsDir() || !validate.OwnedByRootOrUser(info) {
			return nil, ErrPolicy
		}
		if info.Mode().Perm()&0o022 != 0 && (directory == path || info.Mode()&os.ModeSticky == 0) {
			return nil, ErrPolicy
		}
		if directory == path {
			leaf = info
		}
		if filepath.Dir(directory) == directory {
			return leaf, nil
		}
	}
}

func checkNativeExecutable(path string, info os.FileInfo) error {
	base := filepath.Base(path)
	switch strings.ToLower(strings.TrimSuffix(base, ".exe")) {
	case "sh", "bash", "ash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox", "cmd", "powershell", "pwsh", "env":
		return ErrPolicy
	}
	if !info.Mode().IsRegular() || !validate.OwnedByRootOrUser(info) || info.Mode().Perm()&0o022 != 0 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return ErrPolicy
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return policyFileError(err)
	}
	defer func() { _ = root.Close() }()
	file, opened, err := validate.OpenRegular(root, base)
	if err != nil {
		return policyFileError(err)
	}
	defer func() { _ = file.Close() }()
	if !os.SameFile(info, opened) {
		return ErrPolicy
	}
	var magic [4]byte
	if _, err := io.ReadFull(file, magic[:]); err != nil {
		return policyFileError(err)
	}
	switch string(magic[:]) {
	case "\x7fELF", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return nil
	}
	if magic[0] == 'M' && magic[1] == 'Z' {
		return nil
	}
	return ErrPolicy
}

func validEnv(env []string) bool {
	seen := make(map[string]bool, len(env))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "LANG", "LC_ALL", "TZ":
		default:
			return false
		}
		if seen[name] || !strings.Contains(entry, "=") || validate.Text(entry, 256) != nil {
			return false
		}
		seen[name] = true
	}
	return true
}

func validArgs(args []string) bool {
	if len(args) > 128 {
		return false
	}
	for _, arg := range args {
		if validate.Text(arg, 8192) != nil {
			return false
		}
	}
	return true
}

// Result contains raw bounded output. Callers must sanitize before displaying it.
type Result struct {
	Stdout []byte
	Stderr []byte
}

// Run executes one argv within the approved process and output budgets.
func (executable ApprovedExecutable) Run(ctx context.Context, stdin []byte, args ...string) (Result, error) {
	return executable.run(ctx, stdin, nil, args...)
}

// RunWithOutput also returns bounded output on a nonzero exit. The caller must
// redact it before using it in diagnostics.
func (executable ApprovedExecutable) RunWithOutput(ctx context.Context, stdin []byte, args ...string) (Result, error) {
	_, wait, err := executable.Start(ctx, stdin, nil, args...)
	if err != nil {
		return Result{}, err
	}
	return wait()
}

func (executable ApprovedExecutable) run(ctx context.Context, stdin []byte, configure func(*exec.Cmd), args ...string) (Result, error) {
	_, wait, err := executable.start(ctx, stdin, nil, configure, args...)
	if err != nil {
		return Result{}, err
	}
	result, err := wait()
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// Start runs an approved argv and permits the caller to signal readiness or
// graceful shutdown. The caller must call wait once, even after cancellation.
func (executable ApprovedExecutable) Start(ctx context.Context, stdin []byte, stderr io.Writer, args ...string) (
	process *os.Process, wait func() (Result, error), err error,
) {
	return executable.start(ctx, stdin, stderr, nil, args...)
}

func (executable ApprovedExecutable) start(ctx context.Context, stdin []byte, stderr io.Writer, configure func(*exec.Cmd), args ...string) (
	process *os.Process, wait func() (Result, error), err error,
) {
	if executable.program == nil {
		return nil, nil, ErrPolicy
	}
	if len(stdin) > 1<<20 {
		return nil, nil, ErrInput
	}
	args = slices.Clone(args)
	if !validArgs(args) || !executable.policy.AllowArgs(slices.Clone(args)) {
		return nil, nil, ErrArgs
	}
	if err := executable.checkUnchanged(); err != nil {
		return nil, nil, err
	}
	ctx, stop := context.WithTimeout(ctx, executable.policy.Timeout)
	ctx, cancel := context.WithCancelCause(ctx)
	release := func() {
		cancel(nil)
		stop()
	}
	command := executable.command(ctx, args)
	command.Dir = executable.policy.Directory
	command.Env = append([]string{}, executable.policy.Env...)
	command.Stdin = bytes.NewReader(stdin)
	command.WaitDelay = 250 * time.Millisecond
	configureCancel(command)
	if configure != nil {
		configure(command)
	}
	output := capture{remaining: executable.policy.MaxOutput, cancel: cancel}
	command.Stdout = output.writer(&output.stdout)
	command.Stderr = output.writer(&output.stderr)
	if stderr != nil {
		command.Stderr = io.MultiWriter(command.Stderr, stderr)
	}
	if err := command.Start(); err != nil {
		defer release()
		if cause := context.Cause(ctx); cause != nil {
			return nil, nil, cause
		}
		return nil, nil, failure{err}
	}
	return command.Process, func() (Result, error) {
		defer release()
		err := command.Wait()
		if cause := context.Cause(ctx); cause != nil {
			return Result{}, cause
		}
		result := Result{Stdout: output.stdout.Bytes(), Stderr: output.stderr.Bytes()}
		if err != nil {
			return result, failure{err}
		}
		return result, nil
	}, nil
}

func (executable ApprovedExecutable) command(ctx context.Context, args []string) *exec.Cmd {
	command := exec.CommandContext(ctx, executable.path, args...) // #nosec G204 -- Fixed native executable and adapter-validated argv.
	return command
}

func (executable ApprovedExecutable) checkUnchanged() error {
	program, err := os.Lstat(executable.path)
	if err != nil {
		return policyFileError(err)
	}
	if !os.SameFile(program, executable.program) || program.Mode() != executable.program.Mode() ||
		program.Size() != executable.program.Size() || program.ModTime() != executable.program.ModTime() ||
		!validate.OwnedByRootOrUser(program) {
		return ErrPolicy
	}
	directory, err := trustedDirectory(executable.policy.Directory)
	if err != nil {
		return err
	}
	if !os.SameFile(directory, executable.directory) {
		return ErrPolicy
	}
	_, err = trustedDirectory(filepath.Dir(executable.path))
	return err
}

type failure struct{ error }

func (failure) Error() string                         { return ErrRun.Error() }
func (err failure) Unwrap() error                     { return err.error }
func (failure) Is(target error) bool                  { return target == ErrRun }
func (err failure) Format(state fmt.State, verb rune) { _, _ = io.WriteString(state, err.Error()) }

type capture struct {
	mu             sync.Mutex
	remaining      int
	cancel         context.CancelCauseFunc
	stdout, stderr bytes.Buffer
}

type outputWriter struct {
	capture *capture
	buffer  *bytes.Buffer
}

func (capture *capture) writer(buffer *bytes.Buffer) outputWriter {
	return outputWriter{capture: capture, buffer: buffer}
}

func (writer outputWriter) Write(data []byte) (int, error) {
	capture := writer.capture
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(data) > capture.remaining {
		capture.cancel(ErrOutput)
		return 0, ErrOutput
	}
	capture.remaining -= len(data)
	return writer.buffer.Write(data)
}
