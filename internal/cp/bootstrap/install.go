package bootstrap

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
)

const installUsage = "usage: codename-server install preflight [--external-dsn-file /absolute/path [--db-logins-file /absolute/path]] [--restore-dsn-file /absolute/path [--dba-prepared]]\n" + installDatabaseUsage + "\n" + rotateKeyConfirmUsage + "\n" + rotateKeyUsage

func runInstall(ctx context.Context, args []string, stdout, output io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
	switch args[0] {
	case "preflight":
		return runInstallPreflight(ctx, args[1:], output)
	case "database":
		return runInstallDatabase(ctx, args[1:], stdout, output)
	case "confirm-secret-key":
		return runConfirmSecretKey(ctx, args[1:], output)
	case "rotate-secret-key":
		return runRotateSecretKey(ctx, args[1:], output)
	case readWorkerKeyIDs, reloadWorkerKeyIDs:
		return runWorkerKeyIDs(ctx, args[0], args[1:], output)
	case "rotate-db-logins":
		return runDatabaseLoginRotation(ctx, args[1:], output)
	default:
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
}

func runInstallPreflight(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("install preflight", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dsnPath := flags.String("external-dsn-file", "", "private external PostgreSQL DSN file")
	restorePath := flags.String("restore-dsn-file", "", "private restore PostgreSQL DSN file")
	inventory := flags.String("db-logins-file", "", "expected database login inventory")
	prepared := flags.Bool("dba-prepared", false, "verify privileges already prepared by the DBA")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || (*dsnPath == "" && *restorePath == "") || (*prepared && *restorePath == "") || (*inventory != "" && *dsnPath == "") {
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
	if *dsnPath != "" {
		if code := installationPreflight(ctx, *dsnPath, *inventory, output); code != 0 {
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

func installationPreflight(ctx context.Context, dsnPath, inventory string, output io.Writer) int {
	if inventory == "" {
		return databasePreflight(ctx, dsnPath, postgres.CheckExternalInstallation, output)
	}
	config, err := readRecoveryDatabaseConfig(inventory)
	if err != nil {
		return reportCheckpointError(output, err)
	}
	expected := make(map[string]string, len(config.Roles))
	for role, entry := range config.Roles {
		expected["codename_"+role] = entry.Login
	}
	return databasePreflight(ctx, dsnPath, func(ctx context.Context, dsn string) error {
		return postgres.CheckExternalInstallationLogins(ctx, dsn, expected)
	}, output)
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
