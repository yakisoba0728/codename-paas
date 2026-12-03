//go:build unix

package config

import (
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
)

func TestPrivateFileRejectsForeignOwner(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "config")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	if !privateFile(info) || privateFile(testkit.FileInfoWithOwner(t, info, uid+1)) {
		t.Fatal("configuration file requires a trusted owner")
	}
}
