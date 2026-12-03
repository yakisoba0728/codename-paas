//go:build unix

package bootstrap

import (
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
)

func TestOwnershipUsesEffectiveUID(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !owned(info) || owned(testkit.FileInfoWithOwner(t, info, uint32(os.Geteuid())+1)) {
		t.Fatal("configuration ownership check did not match the effective UID")
	}
}
