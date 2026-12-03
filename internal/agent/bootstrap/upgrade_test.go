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
	if pin, err := readAgentPin(nil); pin != nil || err != nil {
		t.Fatalf("local update failed to parse: %v", err)
	}
	if _, err := readAgentPin([]string{"--version", "v1.2.3", "--binary-sha256", digest}); !errors.Is(err, update.ErrPolicy) {
		t.Fatalf("partially pinned input accepted: %v", err)
	}
	pin, err := readAgentPin([]string{"--version", "v1.2.3", "--binary-sha256", digest, "--targets-sha256", digest})
	if err != nil || pin.Version != "v1.2.3" || len(pin.TargetsSHA256) != 32 {
		t.Fatalf("expected complete pin: %+v %v", pin, err)
	}
}
