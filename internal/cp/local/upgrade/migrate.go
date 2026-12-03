//go:build linux

package upgrade

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/ports"
)

// ErrMigrationDSN reports a migrator DSN that goose cannot receive unchanged.
var ErrMigrationDSN = errors.New(`the migrator DSN must be a postgres URL without spaces, quotes, '#', '$' or '\'`)

// GooseDSN returns the migrator URL that goose reads from a dotenv file. The
// role goes into the startup options and the migration lock wait bound into
// the startup parameters, replacing any that the DSN names. Characters that
// dotenv interprets are refused instead of escaped.
func GooseDSN(dsn, role string) (string, error) {
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || strings.ContainsAny(dsn, " \t\r\n'\"`#$\\") {
		return "", ErrMigrationDSN
	}
	query := parsed.Query()
	query.Set("options", "-crole="+role)
	query.Set("lock_timeout", ports.MigrationLockTimeout)
	base, _, _ := strings.Cut(dsn, "?")
	return base + "?" + query.Encode(), nil
}

// ApplyMigrations applies the migrations in files with the pinned goose tool,
// which the binary does not link (12 §11). The DSN from GooseDSN reaches
// goose through a private env file instead of its argv.
func ApplyMigrations(ctx context.Context, goose, dsn string, files fs.FS) error {
	dir, err := os.MkdirTemp("", "codename-expand-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sql, env := filepath.Join(dir, "sql"), filepath.Join(dir, "goose.env")
	if err := os.CopyFS(sql, files); err != nil {
		return err
	}
	if err := os.WriteFile(env, []byte("GOOSE_DRIVER=postgres\nGOOSE_DBSTRING="+dsn+"\n"), 0o600); err != nil {
		return err
	}
	args := []string{"-env", env, "-dir", sql, "-table", "codename_migrations.goose_db_version", "up"}
	program, err := execargv.Approve(execargv.Policy{
		Path: goose, Directory: dir, Timeout: ExpandTimeout, MaxOutput: 1 << 20,
		AllowArgs: func(v []string) bool { return slices.Equal(v, args) },
	})
	if err != nil {
		return err
	}
	_, err = program.Run(ctx, nil, args...)
	return err
}
