//go:build integration

package execargv

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMain(m *testing.M) {
	if slices.Equal(os.Args[1:], []string{"run", "fixture"}) {
		_, _ = os.Stdout.WriteString("/etc/codename/db/initial\n")
		_, _ = os.Stderr.WriteString("pull diagnostics\n")
		os.Exit(0)
	}
	if slices.Contains([]string{"cosign", "docker", "ip"}, filepath.Base(os.Args[0])) {
		echoAgentUpgradeFixture()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestProductFixtureDockerStdoutSeparatesPullDiagnostics(t *testing.T) {
	policy := argvPolicy(t)
	if err := os.Rename(policy.Path, filepath.Join(policy.Directory, "docker")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", policy.Directory)
	var diagnostics bytes.Buffer
	output, err := RunProductFixtureDockerStdout(t.Context(), &diagnostics, "run", "fixture")
	if err != nil || string(output) != "/etc/codename/db/initial\n" || diagnostics.String() != "pull diagnostics\n" {
		t.Fatalf("docker stdout = %q, stderr = %q, error = %v", output, diagnostics.String(), err)
	}
}

func TestFixtureRoleEnvKeepsRuntimeDefaults(t *testing.T) {
	base := []string{"GOGC=10", "GOMEMLIMIT=114MiB", "GOMAXPROCS=4", "GODEBUG=gctrace=1", "CODENAME_ROLE_CONFIG=foreign"}
	overrides := []string{"GOGC=20", "GOMEMLIMIT=120MiB", "GOMAXPROCS=3", "CODENAME_ROLE_CONFIG=fixture"}
	if got, want := fixtureRoleEnv(base, overrides, true), []string{"GODEBUG=gctrace=1", "CODENAME_ROLE_CONFIG=fixture"}; !slices.Equal(got, want) {
		t.Fatalf("measured role environment = %v, want %v", got, want)
	}
	if got := fixtureRoleEnv(base, overrides, false); len(got) != 8 || slices.Contains(got, "CODENAME_ROLE_CONFIG=foreign") {
		t.Fatalf("role environment = %v", got)
	}
}
