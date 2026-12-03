package testkit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// MakeFIFO creates a named pipe in the fixture directory through fixed argv.
func MakeFIFO(t testing.TB) string {
	t.Helper()
	const command = "/usr/bin/mkfifo"
	if _, err := os.Stat(command); os.IsNotExist(err) {
		t.Skip("mkfifo fixture tool is unavailable")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	const name = "fifo"
	args := []string{"-m", "600", "--", name}
	program, err := execargv.Approve(execargv.Policy{
		Path: command, Directory: directory, Timeout: 2 * time.Second, MaxOutput: 1024,
		AllowArgs: func(input []string) bool { return slices.Equal(input, args) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := program.Run(t.Context(), nil, args...); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(directory, name)
}
