//go:build unix

package bootstrap

import (
	"os"
	"syscall"
	"testing"
)

type ownedFile struct {
	os.FileInfo
	uid uint32
}

func (file ownedFile) Sys() any { return &syscall.Stat_t{Uid: file.uid} }

func TestOwnershipUsesEffectiveUID(t *testing.T) {
	uid := uint32(os.Geteuid())
	if !owned(ownedFile{uid: uid}) || owned(ownedFile{uid: uid + 1}) {
		t.Fatal("configuration ownership check did not match the effective UID")
	}
}
