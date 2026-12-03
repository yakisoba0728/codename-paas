//go:build integration

package execargv

import (
	"os/exec"
	"strings"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// IntegrationFixtureEnv retains compiler settings and explicit fixture
// configuration. The product execution environment remains unchanged.
func IntegrationFixtureEnv(base, overrides []string) []string {
	values := make(map[string]string)
	for _, entry := range base {
		name, _, found := strings.Cut(entry, "=")
		if found && !strings.HasPrefix(name, "CODENAME_") && fixtureEnvName(name) {
			values[name] = entry
		}
	}
	for _, entry := range overrides {
		name, _, found := strings.Cut(entry, "=")
		if found {
			values[name] = entry
		}
	}
	env := make([]string, 0, len(values))
	for _, entry := range values {
		env = append(env, entry)
	}
	return env
}

// IntegrationGoPath locates the Go tool for the integration fixture's
// subsequent native executable and trusted-directory checks.
func IntegrationGoPath() (string, error) { return exec.LookPath("go") }

func ApproveIntegrationFixture(policy Policy) (ApprovedExecutable, error) {
	return approve(policy, func(entries []string) bool {
		seen := make(map[string]bool, len(entries))
		for _, entry := range entries {
			name, _, found := strings.Cut(entry, "=")
			if !found || seen[name] || !fixtureEnvName(name) || validate.Text(entry, 4096) != nil {
				return false
			}
			seen[name] = true
		}
		return true
	})
}

func fixtureEnvName(name string) bool {
	switch name {
	case "LANG", "LC_ALL", "TZ", "GOCACHE", "GOMODCACHE", "GOPATH", "GOFLAGS", "GOTOOLCHAIN",
		"GOENV", "CGO_ENABLED", "GOMAXPROCS", "GOWORK", "GOPROXY", "GOSUMDB", "GOPRIVATE",
		"GONOSUMDB", "HOME", "PATH", "TMPDIR", "GODEBUG", "GOGC", "GOMEMLIMIT", "GOCOVERDIR":
		return true
	default:
		return strings.HasPrefix(name, "CODENAME_")
	}
}
