//go:build integration

package execargv

import (
	"slices"
	"testing"
)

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
