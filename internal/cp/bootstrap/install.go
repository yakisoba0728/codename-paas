package bootstrap

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
)

const installUsage = "usage: codename-server install preflight [--external-dsn-file /absolute/path] [--restore-dsn-file /absolute/path [--dba-prepared]]"

func runInstall(ctx context.Context, args []string, output io.Writer) int {
	if len(args) == 0 || args[0] != "preflight" {
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
	flags := flag.NewFlagSet("install preflight", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dsnPath := flags.String("external-dsn-file", "", "private external PostgreSQL DSN file")
	restorePath := flags.String("restore-dsn-file", "", "private restore PostgreSQL DSN file")
	prepared := flags.Bool("dba-prepared", false, "verify privileges already prepared by the DBA")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || (*dsnPath == "" && *restorePath == "") || (*prepared && *restorePath == "") {
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
	if *dsnPath != "" {
		if code := databasePreflight(ctx, *dsnPath, postgres.CheckExternalInstallation, output); code != 0 {
			return code
		}
	}
	if *restorePath != "" {
		check := postgres.CheckExternalRestore
		if *prepared {
			check = postgres.CheckPreparedExternalRestore
		}
		if code := databasePreflight(ctx, *restorePath, check, output); code != 0 {
			return code
		}
	}
	_, _ = fmt.Fprintln(output, "external PostgreSQL 18 role preflight passed")
	return 0
}

func databasePreflight(ctx context.Context, path string, check func(context.Context, string) error, output io.Writer) int {
	dsn, err := readAPISecret(path, 8192)
	if err != nil {
		_, _ = fmt.Fprintln(output, "installation requires a private external PostgreSQL DSN file")
		return 2
	}
	defer clear(dsn)
	value := strings.TrimSpace(string(dsn))
	if value == "" {
		_, _ = fmt.Fprintln(output, "external PostgreSQL DSN is empty")
		return 2
	}
	if err := check(ctx, value); err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 1
	}
	return 0
}
