//go:build integration

package testkit

import (
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

func TestCPRoleEnvKeepsRuntimeDefaults(t *testing.T) {
	base := []string{"GOGC=10", "GOMEMLIMIT=114MiB", "GOMAXPROCS=4", "GODEBUG=gctrace=1", "CODENAME_ROLE_CONFIG=foreign"}
	overrides := []string{"GOGC=20", "GOMEMLIMIT=120MiB", "GOMAXPROCS=3", "CODENAME_ROLE_CONFIG=fixture"}
	got := withoutCPRuntimeOverrides(execargv.IntegrationFixtureEnv(base, overrides))
	slices.Sort(got)
	if want := []string{"CODENAME_ROLE_CONFIG=fixture", "GODEBUG=gctrace=1"}; !slices.Equal(got, want) {
		t.Fatalf("role environment = %v, want %v", got, want)
	}
}
