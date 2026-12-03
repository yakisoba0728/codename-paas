//go:build linux

package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/db/migrations"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	local "github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// ErrMigrationSchema reports a database schema outside this release's
// embedded migrations, which the migration executor refuses before any DDL.
var ErrMigrationSchema = errors.New("the database schema is outside this release's migrations")

// runExpand is the candidate's internal "upgrade expand --version <version>",
// which the installed tool runs with a fixed argv and an empty environment.
// The usage does not list it (D-058 R6DV-008).
func runExpand(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("expand", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	version := flags.String("version", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !update.ValidVersion(*version) || os.Geteuid() != 0 || os.Getuid() != 0 {
		_, _ = fmt.Fprintln(output, upgradeUsage+" (root required)")
		return 2
	}
	err := expandRelease(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(output, "upgrade expand %s: %v\n", *version, err)
	}
	return expandStatus(err)
}

// expandStatus is the exit status that the installed tool reads, with
// ExitMigrationBusy when another run holds the executor lock.
func expandStatus(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ports.ErrMigrationBusy):
		return local.ExitMigrationBusy
	default:
		return 1
	}
}

func expandRelease(ctx context.Context) error {
	cfg, err := local.ReadConfig(local.ConfigPath)
	if err != nil {
		return err
	}
	dsn, err := readAPISecret(cfg.Migration.DSNFile, 4096)
	if err != nil {
		return err
	}
	defer clear(dsn)
	return ExpandSchema(ctx, strings.TrimSpace(string(dsn)), cfg.Migration.Goose)
}

// ExpandSchema is the installation migration executor (12 §4.4). Under the
// executor lock it checks that the schema holds only this release's
// migrations, runs queue.Migrate and then goose over the embedded SQL, and
// checks that every migration is recorded once.
func ExpandSchema(ctx context.Context, dsn, goose string) error {
	return expandSchema(ctx, dsn, goose, work.ID{})
}

func expandSchema(ctx context.Context, dsn, goose string, installation work.ID) error {
	gooseDSN, err := local.GooseDSN(dsn, string(postgres.Migrator))
	if err != nil {
		return err
	}
	versions, err := embeddedVersions()
	if err != nil {
		return err
	}
	lock, err := postgres.LockMigrations(ctx, dsn)
	if err != nil {
		return err
	}
	defer lock.Close(ctx)
	if err := checkSchema(ctx, lock, versions, false); err != nil {
		return err
	}
	if err := queue.Migrate(ctx, lock.Pool()); err != nil {
		return err
	}
	if installation != (work.ID{}) {
		if err := lock.InstallQueueAccess(ctx, installation); err != nil {
			return err
		}
	}
	if err := local.ApplyMigrations(ctx, goose, gooseDSN, migrations.Files); err != nil {
		return err
	}
	return checkSchema(ctx, lock, versions, true)
}

func embeddedVersions() ([]int64, error) {
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil || len(names) == 0 {
		return nil, errors.Join(ErrMigrationSchema, err)
	}
	versions := make([]int64, 0, len(names))
	for _, name := range names {
		prefix, _, _ := strings.Cut(name, "_")
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version < 1 {
			return nil, fmt.Errorf("%w: embedded migration %s", ErrMigrationSchema, name)
		}
		versions = append(versions, version)
	}
	return versions, nil
}

// checkSchema keeps the run inside the binary's compatibility range: every
// applied migration is an embedded one recorded once, and after goose all of
// them are applied.
func checkSchema(ctx context.Context, lock *postgres.Migrations, versions []int64, complete bool) error {
	applied, err := lock.Applied(ctx)
	if err != nil {
		return err
	}
	for version, count := range applied {
		if !slices.Contains(versions, version) {
			return fmt.Errorf("%w: migration %d is not part of this release", ErrMigrationSchema, version)
		}
		if count != 1 {
			return fmt.Errorf("%w: migration %d is recorded %d times", ErrMigrationSchema, version, count)
		}
	}
	if complete && len(applied) != len(versions) {
		return fmt.Errorf("%w: %d of %d migrations are applied", ErrMigrationSchema, len(applied), len(versions))
	}
	return nil
}
