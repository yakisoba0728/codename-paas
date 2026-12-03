//go:build unix

package config

import (
	"os"
	"syscall"
	"testing"
)

type fileInfoWithOwner struct {
	os.FileInfo
	owner uint32
}

func (info fileInfoWithOwner) Sys() any { return &syscall.Stat_t{Uid: info.owner} }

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
	if !privateFile(fileInfoWithOwner{info, uid}) || privateFile(fileInfoWithOwner{info, uid + 1}) {
		t.Fatal("configuration file requires a trusted owner")
	}
}
