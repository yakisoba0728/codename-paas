//go:build linux

package bootstrap

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestRegistryInspectionUsesInstalledRoleUID(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("role IPC requires non-root UIDs")
	}
	uid := os.Geteuid() + 1
	t.Setenv("CODENAME_REGISTRY_INSPECTION_SOCKET", filepath.Join(t.TempDir(), "worker.sock"))
	t.Setenv("CODENAME_REGISTRY_INSPECTION_WORKER_UID", "")
	t.Setenv("CODENAME_WORKER_UID", strconv.Itoa(uid))
	_, read, err := configuredRegistryInspector()
	if err != nil || read == nil {
		t.Fatalf("installed worker UID was not accepted: %v", err)
	}
}
