package bootstrap

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
)

const installUsage = "usage: codename-server install preflight --external-dsn-file /absolute/path\n" + rotateKeyConfirmUsage + "\n" + rotateKeyUsage

func runInstall(ctx context.Context, args []string, output io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "confirm-secret-key":
			return runConfirmSecretKey(ctx, args[1:], output)
		case "rotate-secret-key":
			return runRotateSecretKey(ctx, args[1:], output)
		case readWorkerKeyIDs, reloadWorkerKeyIDs:
			return runWorkerKeyIDs(ctx, args[0], args[1:], output)
		}
	}
	if len(args) == 0 || args[0] != "preflight" {
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
	flags := flag.NewFlagSet("install preflight", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dsnPath := flags.String("external-dsn-file", "", "private external PostgreSQL DSN file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *dsnPath == "" {
		_, _ = fmt.Fprintln(output, installUsage)
		return 2
	}
	dsn, err := readAPISecret(*dsnPath, 8192)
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
	if err := postgres.CheckExternalInstallation(ctx, value); err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 1
	}
	_, _ = fmt.Fprintln(output, "external PostgreSQL 18 backup role preflight passed")
	return 0
}
