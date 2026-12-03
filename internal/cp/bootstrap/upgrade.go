//go:build linux

package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	local "github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const upgradeUsage = "usage: codename-server upgrade [--auto | --revert | --check [--sha256 DIGEST] | --reset-floor]"

// upgradeConfig and upgradeState are the root-owned host paths; tests point
// them at a private folder.
var upgradeConfig, upgradeState = local.ConfigPath, local.StatePath

type upgradeArgs struct {
	auto, revert, check, resetFloor bool
	digest                          string
}

func runUpgrade(ctx context.Context, args []string, output io.Writer) int {
	if len(args) > 0 && args[0] == "expand" {
		return runExpand(ctx, args[1:], output)
	}
	options, err := parseUpgrade(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, upgradeUsage)
		return 0
	}
	if err != nil || os.Geteuid() != 0 || os.Getuid() != 0 {
		_, _ = fmt.Fprintln(output, upgradeUsage+" (root required)")
		return 2
	}
	if err := applyHostUpgrade(ctx, options, output); err != nil {
		_, _ = fmt.Fprintln(output, "upgrade:", err)
		return 1
	}
	return 0
}

func parseUpgrade(args []string) (upgradeArgs, error) {
	var options upgradeArgs
	flags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&options.auto, "auto", false, "apply after the publication delay if opted in")
	flags.BoolVar(&options.revert, "revert", false, "reinstall the prior compatible release")
	flags.BoolVar(&options.check, "check", false, "verify and report the available release")
	flags.StringVar(&options.digest, "sha256", "", "expected binary digest for release verification")
	flags.BoolVar(&options.resetFloor, "reset-floor", false, "forget the last verified release floor")
	if err := flags.Parse(args); err != nil {
		return upgradeArgs{}, err
	}
	if flags.NArg() != 0 || (options.auto && (options.revert || options.check)) || (options.resetFloor && flags.NFlag() != 1) ||
		(options.revert && options.check) || (!options.check && options.digest != "") {
		return upgradeArgs{}, update.ErrPolicy
	}
	return options, nil
}

func applyHostUpgrade(ctx context.Context, options upgradeArgs, output io.Writer) (result error) {
	cfg, err := local.ReadConfig(upgradeConfig)
	if err != nil || (options.auto && !cfg.Auto) {
		return err
	}
	unlock, err := update.Lock(upgradeState)
	if err != nil {
		return err
	}
	defer unlock()
	if options.resetFloor {
		return update.ResetFloor(upgradeState, output)
	}
	if err := local.PrepareRuntime(local.RuntimePath); err != nil {
		return err
	}
	if options.check && options.digest == "" {
		defer func() {
			if result != nil {
				_ = local.RemoveRuntimeFile(local.NoticePath)
			}
		}()
	}
	cfg.Repository.StateDir, cfg.Repository.Component = upgradeState, update.Server
	fetch, err := egress.Downloads(egress.New(), cfg.Repository.Repository)
	if err != nil {
		return err
	}
	repo, err := update.NewRepository(cfg.Repository, fetch, output)
	if err != nil {
		return err
	}
	if options.check {
		view, err := repo.Open(ctx)
		if err != nil {
			return err
		}
		installed, err := local.InstalledVersion(cfg)
		if err != nil {
			return err
		}
		return checkRelease(ctx, view, options.digest, installed, output)
	}
	waiting := output
	if options.auto {
		waiting = nil
	}
	return runHostTransition(ctx, cfg, repo, options.auto, options.revert, waiting)
}

// checkRelease verifies the signed latest release. With a digest it is the
// installer's promotion check; otherwise it refreshes the release notice.
func checkRelease(ctx context.Context, view *update.View, expected, installed string, output io.Writer) error {
	version := view.Latest().Version
	if expected != "" {
		signed, err := view.Digest(version)
		digest, decodeErr := hex.DecodeString(expected)
		if err != nil || decodeErr != nil || len(digest) != sha256.Size || [sha256.Size]byte(digest) != signed {
			return update.ErrPolicy
		}
	}
	if _, err := view.Download(ctx, version, nil); err != nil {
		return err
	}
	if _, err := view.Digest(version); err != nil {
		return err
	}
	recall := view.Latest().Recall()
	if expected != "" {
		return recall
	}
	if recall != nil {
		_, _ = fmt.Fprintln(output, "upgrade:", recall)
	}
	return local.PublishNotice(local.NoticePath, view.Latest(), view.ExpiresAt(), installed)
}

// runHostTransition runs one upgrade or revert. A manual run passes waiting,
// where it announces that it waits for another migration run.
func runHostTransition(ctx context.Context, cfg local.Config, repo update.Repository, auto, revert bool, waiting io.Writer) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil {
		return errAPIConfiguration
	}
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), postgres.Recovery)
	if err != nil {
		return err
	}
	defer store.Close()
	host := local.NewSystemHost(cfg, waiting)
	defer host.KeepAlive(ctx)()
	run := local.Coordinator{
		Host: host, Fence: local.DatabaseFence{Store: store, Installation: installation},
		Now: time.Now, AutoEnabled: cfg.Auto,
	}
	view, err := repo.Open(ctx)
	if err != nil {
		return run.Reject(ctx, "", "verification", err)
	}
	if revert {
		return run.Revert(ctx, view)
	}
	return run.Apply(ctx, view, auto)
}
