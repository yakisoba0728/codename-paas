package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
)

const usage = "usage: codename-server --role api|gateway|worker|signer"

var errUsage = errors.New(usage)
var errRoot = errors.New("control plane requires a non-root user")

// Run validates the selected control-plane role before entering its lifecycle.
func Run(ctx context.Context, args []string, output io.Writer) int {
	role, err := configuration(args, os.Getuid(), os.Geteuid())
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, usage)
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(output, nil)).With("component", role)
	logger.InfoContext(ctx, "bootstrap started", "phase", "started")
	<-ctx.Done()
	logger.InfoContext(ctx, "bootstrap stopped", "phase", "stopped")
	return 0
}

func configuration(args []string, uid, effectiveUID int) (string, error) {
	flags := flag.NewFlagSet("codename-server", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	role := flags.String("role", "", "control-plane role")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return "", flag.ErrHelp
	} else if err != nil || flags.NArg() != 0 {
		return "", errUsage
	}

	switch *role {
	case "api", "gateway", "worker", "signer":
	default:
		return "", errUsage
	}
	if uid == 0 || effectiveUID == 0 {
		return "", errRoot
	}
	return *role, nil
}
