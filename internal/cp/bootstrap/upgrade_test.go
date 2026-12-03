//go:build linux

package bootstrap

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	local "github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/ports"
)

func TestUpgradeRootCommand(t *testing.T) {
	var output bytes.Buffer
	if code := Run(t.Context(), []string{"upgrade", "--help"}, &output); code != 0 {
		t.Fatalf("upgrade help returned %d: %s", code, &output)
	}
	for _, flags := range [][]string{{"--auto", "--revert"}, {"--check", "--auto"}, {"--sha256", "123"}, {"junk"},
		{"--reset-floor", "--auto"}, {"--reset-floor", "--check"}, {"--reset-floor", "--revert"}} {
		if _, err := parseUpgrade(flags); err == nil {
			t.Fatalf("accepted incompatible flags %v", flags)
		}
	}
	if options, err := parseUpgrade([]string{"--reset-floor"}); err != nil || !options.resetFloor {
		t.Fatalf("floor reset: %+v %v", options, err)
	}
	if os.Getuid() != 0 && Run(t.Context(), []string{"upgrade"}, &output) != 2 {
		t.Fatalf("non-root process reached the host upgrade: %s", &output)
	}
}

// R6DV-008: the candidate's internal expand command stays out of the usage,
// takes only a valid --version and reports a busy executor lock as
// ExitMigrationBusy to the installed tool.
func TestUpgradeExpandCommand(t *testing.T) {
	var output bytes.Buffer
	if code := Run(t.Context(), []string{"upgrade", "--help"}, &output); code != 0 || strings.Contains(output.String(), "expand") {
		t.Fatalf("upgrade usage lists expand: %s", &output)
	}
	for _, args := range [][]string{{}, {"--version", "1.1.0"}, {"--version", "v1.1.0", "junk"}, {"--sha256", "00"}} {
		if code := Run(t.Context(), append([]string{"upgrade", "expand"}, args...), &output); code != 2 {
			t.Fatalf("expand %v returned %d: %s", args, code, &output)
		}
	}
	if os.Getuid() != 0 && Run(t.Context(), []string{"upgrade", "expand", "--version", "v1.1.0"}, &output) != 2 {
		t.Fatalf("non-root process reached the migration executor: %s", &output)
	}
	for err, code := range map[error]int{
		nil: 0, fmt.Errorf("lock: %w", ports.ErrMigrationBusy): local.ExitMigrationBusy, ErrMigrationSchema: 1,
	} {
		if got := expandStatus(err); got != code {
			t.Fatalf("expand status for %v = %d; want %d", err, got, code)
		}
	}
}
