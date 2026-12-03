//go:build linux

package bootstrap

import (
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/update"
)

func TestAgentUpgradePin(t *testing.T) {
	digest := strings.Repeat("a", 64)
	if options, err := readAgentArgs(nil); options != (agentArgs{}) || err != nil {
		t.Fatalf("local update failed to parse: %v", err)
	}
	if options, err := readAgentArgs([]string{"--reset-floor"}); !options.resetFloor || options.pin != nil || err != nil {
		t.Fatalf("floor reset failed to parse: %+v %v", options, err)
	}
	if _, err := readAgentArgs([]string{"--reset-floor", "--version", "v1.2.3"}); !errors.Is(err, update.ErrPolicy) {
		t.Fatalf("floor reset combined with a pin: %v", err)
	}
	if _, err := readAgentArgs([]string{"--version", "v1.2.3", "--binary-sha256", digest}); !errors.Is(err, update.ErrPolicy) {
		t.Fatalf("partially pinned input accepted: %v", err)
	}
	short := strings.Repeat("a", 32)
	for _, args := range [][]string{
		{"--version", "v1.2.3", "--binary-sha256", short, "--targets-sha256", digest},
		{"--version", "v1.2.3", "--binary-sha256", digest, "--targets-sha256", short},
		{"--version", "1.2.3", "--binary-sha256", digest, "--targets-sha256", digest},
	} {
		if _, err := readAgentArgs(args); !errors.Is(err, update.ErrPolicy) {
			t.Fatalf("malformed pin %q accepted: %v", args, err)
		}
	}
	options, err := readAgentArgs([]string{"--version", "v1.2.3", "--binary-sha256", digest, "--targets-sha256", digest})
	if err != nil || options.pin.Version != "v1.2.3" || len(options.pin.TargetsSHA256) != 32 || options.resetFloor {
		t.Fatalf("expected complete pin: %+v %v", options, err)
	}
}
