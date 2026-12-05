//go:build integration

package execargv

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// echoAgentUpgradeFixture stands in for ip and cosign: it prints its argv, its working directory and whether the key
// password is set and empty.
func echoAgentUpgradeFixture() {
	directory, _ := os.Getwd()
	password, set := os.LookupEnv("COSIGN_PASSWORD")
	_, _ = fmt.Printf("%s|%s|%t\n", strings.Join(os.Args[1:], " "), directory, set && password == "")
}

// agentUpgradeProgram installs the test binary as name in a trusted directory on PATH and returns its path.
func agentUpgradeProgram(t *testing.T, name string) string {
	t.Helper()
	policy := argvPolicy(t)
	path := filepath.Join(policy.Directory, name)
	if err := os.Rename(policy.Path, path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", policy.Directory)
	return path
}

// TestAgentUpgradeFixtureArgs runs each approved argv of the agent upgrade journey through the fixture program and
// refuses every other one before a program is looked up.
func TestAgentUpgradeFixtureArgs(t *testing.T) {
	t.Run("docker", func(t *testing.T) {
		agentUpgradeProgram(t, "docker")
		output, code, err := RunAgentUpgradeFixtureDocker(t.Context(), nil, "run", "fixture")
		if err != nil || code != 0 || string(output) != "/etc/codename/db/initial\npull diagnostics\n" {
			t.Fatalf("control: docker run = %q, %d, %v", output, code, err)
		}
		for _, args := range [][]string{nil, {"run"}, {"stop", "fixture"}, {"login", "registry"}, {"run", "a\x00b"}} {
			if _, _, err := RunAgentUpgradeFixtureDocker(t.Context(), nil, args...); !errors.Is(err, ErrArgs) {
				t.Errorf("docker %q = %v, want ErrArgs", args, err)
			}
		}
	})
	t.Run("ip", func(t *testing.T) {
		agentUpgradeProgram(t, "ip")
		for _, args := range [][]string{{"-o", "addr", "show"}, {"route", "get", "192.0.2.1"}, {"route", "get", "2001:db8::1"}} {
			output, err := RunAgentUpgradeFixtureIP(t.Context(), args...)
			if err != nil || !strings.HasPrefix(string(output), strings.Join(args, " ")+"|") {
				t.Fatalf("control: ip %q = %q, %v", args, output, err)
			}
		}
		for _, args := range [][]string{nil, {"-o", "addr"}, {"addr", "show"}, {"route", "get", "mirror.test"},
			{"route", "get", "192.0.2.1", "from"}, {"route", "add", "192.0.2.1"}, {"link", "set", "eth0", "down"}} {
			if _, err := RunAgentUpgradeFixtureIP(t.Context(), args...); !errors.Is(err, ErrArgs) {
				t.Errorf("ip %q = %v, want ErrArgs", args, err)
			}
		}
	})
	t.Run("cosign", func(t *testing.T) {
		cosign := agentUpgradeProgram(t, "cosign")
		directory := t.TempDir()
		output, err := RunAgentUpgradeFixtureCosign(t.Context(), cosign, directory, "verify-blob", "SHA256SUMS")
		if err != nil || string(output) != "verify-blob SHA256SUMS|"+directory+"|true\n" {
			t.Fatalf("control: cosign verify-blob = %q, %v", output, err)
		}
		refused := map[string]func() error{
			"relative cosign": func() error {
				_, err := RunAgentUpgradeFixtureCosign(t.Context(), "cosign", directory, "verify-blob")
				return err
			},
			"another program": func() error {
				_, err := RunAgentUpgradeFixtureCosign(t.Context(), filepath.Join(filepath.Dir(cosign), "sh"), directory, "verify-blob")
				return err
			},
			"relative directory": func() error {
				_, err := RunAgentUpgradeFixtureCosign(t.Context(), cosign, "keys", "verify-blob")
				return err
			},
			"no subcommand": func() error { _, err := RunAgentUpgradeFixtureCosign(t.Context(), cosign, directory); return err },
			"another subcommand": func() error {
				_, err := RunAgentUpgradeFixtureCosign(t.Context(), cosign, directory, "upload", "blob")
				return err
			},
		}
		for name, run := range refused {
			if err := run(); !errors.Is(err, ErrArgs) {
				t.Errorf("%s = %v, want ErrArgs", name, err)
			}
		}
	})
	t.Run("systemctl", func(t *testing.T) {
		for _, unit := range []string{"", "ssh.service", "codename-agent.service --all", "../codename-agent.service"} {
			if _, err := AgentUpgradeFixtureUnit(t.Context(), unit); !errors.Is(err, ErrArgs) {
				t.Errorf("unit %q = %v, want ErrArgs", unit, err)
			}
		}
		if _, err := os.Stat("/usr/bin/systemctl"); err != nil {
			t.Skipf("control needs /usr/bin/systemctl: %v", err)
		}
		output, err := AgentUpgradeFixtureUnit(t.Context(), "codename-agent.service")
		if err != nil || !strings.Contains(string(output), "ActiveState=") || !strings.Contains(string(output), "MainPID=") {
			t.Fatalf("control: systemctl show = %q, %v", output, err)
		}
	})
}
