package bootstrap

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestAPIRefusesConnectorCredentialRegistry keeps cluster write credentials out
// of the API's reach: the default assembly resolves no cluster verifier, and a
// configured credential registry stops startup before the file is opened.
func TestAPIRefusesConnectorCredentialRegistry(t *testing.T) {
	t.Setenv(backupProbeSocket, "")
	t.Setenv("CODENAME_REGISTRY_INSPECTION_SOCKET", "")
	t.Setenv("CODENAME_REGISTRY_INSPECTION_WORKER_UID", "")
	t.Setenv(clusterRegistryFile, "")
	var deps APIDependencies
	if err := configureReleaseAPI(&deps, &ReleaseDependencies{}); err != nil || deps.ResolveCluster != nil {
		t.Fatalf("default API assembly: cluster resolver %t, %v", deps.ResolveCluster != nil, err)
	}

	// Opening a FIFO for reading blocks until a writer appears, so any attempt
	// to read the registry stalls startup instead of returning.
	registry := filepath.Join(t.TempDir(), "clusters.json")
	if err := syscall.Mkfifo(registry, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(clusterRegistryFile, registry)
	result := make(chan error, 1)
	go func() { result <- configureReleaseAPI(&APIDependencies{}, &ReleaseDependencies{}) }()
	select {
	case err := <-result:
		if !errors.Is(err, errClusterCredentials) {
			t.Fatalf("API accepted a connector credential registry: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("API opened the connector credential registry")
	}
}
