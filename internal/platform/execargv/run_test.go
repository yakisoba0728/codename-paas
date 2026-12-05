package execargv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestArgvChild(t *testing.T) {
	for i, value := range os.Args {
		if value == "--argv-fixture" && i+1 < len(os.Args) {
			switch os.Args[i+1] {
			case "echo":
				data, err := io.ReadAll(io.LimitReader(os.Stdin, 64))
				if err != nil {
					t.Fatal(err)
				}
				_, _ = fmt.Fprint(os.Stdout, os.Args[i+2], ":", string(data), ":", os.Getenv("LANG"), ":", os.Getenv("ARGV_PARENT_SECRET"))
			case "large":
				_, _ = fmt.Fprint(os.Stderr, strings.Repeat("x", 1024))
			case "sleep":
				time.Sleep(30 * time.Second)
			case "exit":
				_, _ = fmt.Fprint(os.Stderr, "untrusted-process-details")
				os.Exit(17)
			}
			os.Exit(0)
		}
	}
}

func argvPolicy(t *testing.T) Policy {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	binary, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(directory, "argv-fixture")
	if err := os.WriteFile(path, binary, 0o700); err != nil {
		t.Fatal(err)
	}
	return Policy{Path: path, Directory: directory, Env: []string{"LANG=C"}, Timeout: 6 * time.Second, MaxOutput: 256,
		AllowArgs: func(args []string) bool {
			if len(args) < 4 || args[0] != "-test.run=^TestArgvChild$" || args[1] != "--" || args[2] != "--argv-fixture" {
				return false
			}
			switch args[3] {
			case "echo":
				return len(args) == 5 && !strings.HasPrefix(args[4], "-")
			case "large", "sleep", "exit":
				return len(args) == 4
			default:
				return false
			}
		},
	}
}

func TestSecurity_ArgvBoundary(t *testing.T) {
	t.Setenv("ARGV_PARENT_SECRET", "parent-secret")
	policy := argvPolicy(t)
	executable, err := Approve(policy)
	if err != nil {
		t.Fatal(err)
	}
	policy.Env[0] = "LANG=modified"
	base := []string{"-test.run=^TestArgvChild$", "--", "--argv-fixture"}
	path := filepath.Join(t.TempDir(), "touched")
	payload := "a; touch " + path + " && $(echo unexpected)"
	result, err := executable.Run(t.Context(), []byte("stdin"), append(base, "echo", payload)...)
	if err != nil || string(result.Stdout) != payload+":stdin:C:" {
		t.Fatalf("literal argv: %+v, %v", result, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("argv payload had a file system effect")
	}
	if _, err := executable.Run(t.Context(), make([]byte, 1<<20+1)); !errors.Is(err, ErrInput) {
		t.Fatalf("input limit: %v", err)
	}
	for _, args := range [][]string{
		append(base, "echo", "--danger"),
		append(base, "echo", "a\x00b"),
		append(base, "echo", strings.Repeat("x", 8193)),
		{"-c", payload},
		make([]string, 129),
	} {
		if _, err := executable.Run(t.Context(), nil, args...); !errors.Is(err, ErrArgs) {
			t.Fatalf("bad argv: %v", err)
		}
	}
}

func TestSecurity_ProcessLimits(t *testing.T) {
	executable, err := Approve(argvPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		operation string
		want      error
	}{
		{"large", ErrOutput}, {"sleep", context.DeadlineExceeded}, {"exit", ErrRun},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			executable := executable
			if tc.operation == "sleep" {
				executable.policy.Timeout = 100 * time.Millisecond
			}
			result, err := executable.Run(t.Context(), nil, "-test.run=^TestArgvChild$", "--", "--argv-fixture", tc.operation)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(result.Stdout)+len(result.Stderr) != 0 || strings.Contains(fmt.Sprintf("%v %#v", err, err), "untrusted-process-details") {
				t.Fatal("process error exposed untrusted output")
			}
			var exit interface{ ExitCode() int }
			if tc.operation == "exit" && (!errors.As(err, &exit) || exit.ExitCode() != 17) {
				t.Fatal("process failure lost the exit code")
			}
		})
	}
}

func TestSecurity_ExecutablePolicy(t *testing.T) {
	policy := argvPolicy(t)
	script := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Policy){
		func(policy *Policy) { policy.Path = "/bin/sh" },
		func(policy *Policy) { policy.Path = script },
		func(policy *Policy) { policy.Path = "fixture" },
		func(policy *Policy) { policy.Directory = script },
		func(policy *Policy) { policy.Env = []string{"LD_PRELOAD=/tmp/bad.so"} },
		func(policy *Policy) { policy.Env = []string{"LANG=C", "LANG=x"} },
		func(policy *Policy) { policy.AllowArgs = nil },
		func(policy *Policy) { policy.MaxOutput = 0 },
	} {
		modified := policy
		mutate(&modified)
		if _, err := Approve(modified); !errors.Is(err, ErrPolicy) {
			t.Errorf("unsafe policy accepted: %v", err)
		}
	}
	if _, err := (ApprovedExecutable{}).Run(t.Context(), nil); !errors.Is(err, ErrPolicy) {
		t.Fatalf("zero executable: %v", err)
	}
}

func TestSecurity_ApprovedPathIdentity(t *testing.T) {
	policy := argvPolicy(t)
	executable, err := Approve(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(policy.Path, policy.Path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(policy.Path+".old", policy.Path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(policy.Path+".link", policy.Path); err != nil {
		t.Fatal(err)
	}
	_, err = executable.Run(t.Context(), nil, "-test.run=^TestArgvChild$", "--", "--argv-fixture", "echo", "fixture")
	if !errors.Is(err, ErrPolicy) {
		t.Fatalf("approved executable path changed: %v", err)
	}
	if err := os.Chmod(policy.Directory, 0o777); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(policy.Directory, 0o700) }()
	policy.Path += ".old"
	if _, err := Approve(policy); !errors.Is(err, ErrPolicy) {
		t.Fatalf("untrusted working directory accepted: %v", err)
	}
}

// approveChild approves the re-executed test binary. A coverage build of the child
// writes its counters to GOCOVERDIR at exit and otherwise adds a warning to stderr,
// so a coverage run passes a private directory that the product environment policy
// refuses. Other runs approve through Approve unchanged.
func approveChild(t *testing.T, policy Policy) (ApprovedExecutable, error) {
	t.Helper()
	if testing.CoverMode() == "" {
		return Approve(policy)
	}
	const coverDir = "GOCOVERDIR="
	policy.Env = append(slices.Clone(policy.Env), coverDir+t.TempDir())
	return approve(policy, func(env []string) bool {
		return validEnv(slices.DeleteFunc(slices.Clone(env), func(entry string) bool { return strings.HasPrefix(entry, coverDir) }))
	})
}

func TestRunWithOutputReturnsBoundedStderrOnExit(t *testing.T) {
	executable, err := approveChild(t, argvPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := executable.RunWithOutput(t.Context(), nil, "-test.run=^TestArgvChild$", "--", "--argv-fixture", "exit")
	if !errors.Is(err, ErrRun) || string(result.Stderr) != "untrusted-process-details" ||
		strings.Contains(err.Error(), string(result.Stderr)) {
		t.Fatalf("diagnostics output or error boundary changed: %v, %v", result, err)
	}
}
