package bootstrap

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestConfiguredEdgeChecksFailsClosedWithoutWorker(t *testing.T) {
	var deps APIDependencies
	var releases ReleaseDependencies
	t.Setenv(edgeCheckSocket, "")
	t.Setenv("CODENAME_EDGE_CHECK_WORKER_UID", "")
	if err := configureEdgeChecks(&deps, &releases); err != nil || releases.TailnetRedeemer != nil || deps.VerifyProviderAccount != nil {
		t.Fatalf("unconfigured checks: %v", err)
	}
	t.Setenv(edgeCheckSocket, filepath.Join(t.TempDir(), "edge.sock"))
	if err := configureEdgeChecks(&deps, &releases); err == nil {
		t.Fatal("socket path without a worker UID was accepted")
	}
	t.Setenv("CODENAME_EDGE_CHECK_WORKER_UID", strconv.Itoa(os.Geteuid()+1))
	if err := configureEdgeChecks(&deps, &releases); err != nil {
		t.Fatal(err)
	}
	if releases.TailnetRedeemer == nil || deps.VerifyProviderAccount == nil || releases.TailnetReady(t.Context()) {
		t.Fatal("disconnected worker advertised join material")
	}
}
