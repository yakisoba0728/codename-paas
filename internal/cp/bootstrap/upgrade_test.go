//go:build linux

package bootstrap

import (
	"bytes"
	"os"
	"testing"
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
