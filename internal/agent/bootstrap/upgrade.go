//go:build linux

package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const agentUpgradeUsage = "usage: codename-agent upgrade [--version VERSION --binary-sha256 SHA256 --targets-sha256 SHA256 | --reset-floor]"

const (
	agentPolicy  = "/etc/codename/agent-upgrade.json"
	agentState   = "/var/lib/codename-agent-upgrade"
	agentBinary  = "/usr/local/bin/codename-agent"
	agentCurrent = agentState + "/current"
)

type agentUpgradeConfig struct {
	Repository       update.Config `json:"release"`
	InstalledVersion string        `json:"installedVersion"`
	Health           string        `json:"health"`
}

func runAgentUpgrade(ctx context.Context, args []string, output io.Writer) int {
	options, err := readAgentArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, agentUpgradeUsage)
		return 0
	}
	if err != nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		_, _ = fmt.Fprintln(output, agentUpgradeUsage+" (root required)")
		return 2
	}
	if err := applyAgentUpgrade(ctx, options, output); err != nil {
		_, _ = fmt.Fprintln(output, "agent upgrade:", err)
		return 1
	}
	return 0
}

type agentArgs struct {
	pin        *update.Pin
	resetFloor bool
}

func readAgentArgs(args []string) (agentArgs, error) {
	flags := flag.NewFlagSet("agent upgrade", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	version := flags.String("version", "", "pinned release version")
	binaryDigest := flags.String("binary-sha256", "", "pinned binary digest")
	targetsDigest := flags.String("targets-sha256", "", "pinned TUF targets digest")
	resetFloor := flags.Bool("reset-floor", false, "forget the last verified release floor")
	if err := flags.Parse(args); err != nil {
		return agentArgs{}, err
	}
	if flags.NArg() != 0 || (*resetFloor && flags.NFlag() != 1) {
		return agentArgs{}, update.ErrPolicy
	}
	if flags.NFlag() == 0 || *resetFloor {
		return agentArgs{resetFloor: *resetFloor}, nil
	}
	binary, binErr := hex.DecodeString(*binaryDigest)
	targets, tufErr := hex.DecodeString(*targetsDigest)
	if !update.ValidVersion(*version) || binErr != nil || tufErr != nil || len(binary) != sha256.Size || len(targets) != sha256.Size {
		return agentArgs{}, update.ErrPolicy
	}
	return agentArgs{pin: &update.Pin{Version: *version, BinarySHA256: binary, TargetsSHA256: targets}}, nil
}

func applyAgentUpgrade(ctx context.Context, options agentArgs, output io.Writer) error {
	cfg, err := readAgentUpgradeConfig()
	if err != nil {
		return err
	}
	unlock, err := update.Lock(agentState)
	if err != nil {
		return err
	}
	defer unlock()
	if options.resetFloor {
		return update.ResetFloor(agentState, output)
	}
	current, err := readAgentVersion(cfg.InstalledVersion)
	if err != nil {
		return err
	}
	run, err := agentUpdater(cfg, output)
	if err != nil {
		return err
	}
	var latest string
	open := run.Open
	run.Open = func(ctx context.Context) (executor.AgentRelease, error) {
		view, err := open(ctx)
		if err == nil {
			latest = view.Latest().Version
		}
		return view, err
	}
	if err := run.Apply(ctx, current, options.pin); err != nil {
		return err
	}
	return update.WriteFile(agentCurrent, []byte(latest+"\n"), 0600)
}

func readAgentUpgradeConfig() (agentUpgradeConfig, error) {
	raw, err := update.ReadFile(agentPolicy, 16<<10)
	if err != nil {
		return agentUpgradeConfig{}, err
	}
	var cfg agentUpgradeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || !update.ValidVersion(cfg.InstalledVersion) {
		return agentUpgradeConfig{}, update.ErrPolicy
	}
	cfg.Repository.StateDir, cfg.Repository.Component = agentState, update.Agent
	return cfg, nil
}

func readAgentVersion(initial string) (string, error) {
	raw, err := update.ReadFile(agentCurrent, 128)
	if errors.Is(err, os.ErrNotExist) {
		return initial, nil
	}
	return strings.TrimSpace(string(raw)), err
}

func agentUpdater(cfg agentUpgradeConfig, notice io.Writer) (executor.AgentUpgrade, error) {
	fetch, err := egress.Downloads(egress.New(), cfg.Repository.Repository)
	if err != nil {
		return executor.AgentUpgrade{}, err
	}
	repo, err := update.NewRepository(cfg.Repository, fetch, notice)
	if err != nil {
		return executor.AgentUpgrade{}, err
	}
	health, err := agentHealth(cfg.Health)
	if err != nil {
		return executor.AgentUpgrade{}, err
	}
	return executor.AgentUpgrade{
		Open: func(ctx context.Context) (executor.AgentRelease, error) { return repo.Open(ctx) }, Health: health,
		ReadActive: func() ([sha256.Size]byte, error) {
			raw, err := update.ReadFile(agentBinary, 256<<20)
			return sha256.Sum256(raw), err
		},
		Install: func(raw []byte) error { return update.WriteFile(agentBinary, raw, 0755) },
	}, nil
}

func agentHealth(path string) (func(context.Context) error, error) {
	args := []string{"restart", "codename-agent.service"}
	restart, err := execargv.Approve(execargv.Policy{
		Path: "/usr/bin/systemctl", Directory: "/", Timeout: time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(value []string) bool { return slices.Equal(value, args) },
	})
	if err != nil {
		return nil, err
	}
	probe, err := execargv.Approve(execargv.Policy{
		Path: path, Directory: "/", Timeout: time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool { return len(args) == 0 },
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		if _, err := restart.Run(ctx, nil, args...); err != nil {
			return err
		}
		_, err := probe.Run(ctx, nil)
		return err
	}, nil
}
