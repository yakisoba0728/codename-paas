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
	"github.com/codename-dev/codename/internal/transport/release"
)

const upgradeUsage = "usage: codename-server upgrade [--auto | --revert | --check [--sha256 DIGEST]]"

type upgradeArgs struct {
	auto, revert, check bool
	digest              string
}

func runUpgrade(ctx context.Context, args []string, output io.Writer) int {
	options, err := parseUpgrade(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, upgradeUsage)
		return 0
	}
	if err != nil || os.Geteuid() != 0 || os.Getuid() != 0 {
		_, _ = fmt.Fprintln(output, upgradeUsage+" (root required)")
		return 2
	}
	if err := applyHostUpgrade(ctx, options); err != nil {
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
	if err := flags.Parse(args); err != nil {
		return upgradeArgs{}, err
	}
	if flags.NArg() != 0 || (options.auto && (options.revert || options.check)) ||
		(options.revert && options.check) || (!options.check && options.digest != "") {
		return upgradeArgs{}, update.ErrPolicy
	}
	return options, nil
}

func applyHostUpgrade(ctx context.Context, options upgradeArgs) (result error) {
	cfg, err := local.ReadConfig(local.ConfigPath)
	if err != nil || (options.auto && !cfg.Auto) {
		return err
	}
	unlock, err := update.Lock(local.StatePath)
	if err != nil {
		return err
	}
	defer unlock()
	if options.check && options.digest == "" {
		defer func() {
			if result != nil {
				_ = os.Remove(local.NoticePath)
			}
		}()
	}
	cfg.Repository.StateDir, cfg.Repository.Component = local.StatePath, update.Server
	fetch, err := release.New(cfg.Repository.Repository)
	if err != nil {
		return err
	}
	repo, err := update.NewRepository(cfg.Repository, fetch.GetRelease)
	if err != nil {
		return err
	}
	if options.check {
		view, err := repo.Open(ctx)
		if err != nil {
			return err
		}
		return checkRelease(ctx, view, options.digest)
	}
	return runHostTransition(ctx, cfg, repo, options.auto, options.revert)
}

func checkRelease(ctx context.Context, view *update.View, expected string) error {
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
	if expected != "" {
		return nil
	}
	return local.WriteNotice(view)
}

func runHostTransition(ctx context.Context, cfg local.Config, repo update.Repository, auto, revert bool) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil {
		return errAPIConfiguration
	}
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), postgres.Recovery)
	if err != nil {
		return err
	}
	defer store.Close()
	fence := upgradeFence{store, installation}
	view, err := repo.Open(ctx)
	if err != nil {
		return local.RecordRejection(ctx, fence, "", "verification", err)
	}
	host, err := local.NewSystemHost(cfg)
	if err != nil {
		return local.RecordRejection(ctx, fence, view.Latest().Version, "preflight", err)
	}
	run := local.Coordinator{Host: host, Fence: fence, Now: time.Now, AutoEnabled: cfg.Auto}
	if revert {
		return run.Revert(ctx, view)
	}
	return run.Apply(ctx, view, auto)
}

type upgradeFence struct {
	store        *postgres.Store
	installation work.ID
}

func (f upgradeFence) Locked(ctx context.Context) (bool, error) {
	return f.store.UpgradeLocked(ctx, f.installation)
}
func (f upgradeFence) Begin(ctx context.Context, a local.Audit, resume bool) error {
	return f.store.SetUpgradeFence(ctx, f.installation, a.ID, a.Action, a.Version, a.Stage, resume, true, true)
}
func (f upgradeFence) Finish(ctx context.Context, a local.Audit, locked bool) error {
	return f.store.SetUpgradeFence(ctx, f.installation, a.ID, a.Action, a.Version, a.Stage, true, locked, false)
}

func (f upgradeFence) Reject(ctx context.Context, a local.Audit) error {
	return f.store.RecordUpgradeRejection(ctx, f.installation, a.ID, a.Action, a.Version, a.Stage)
}
