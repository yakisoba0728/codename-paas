package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/codename-dev/codename/internal/platform/log"
)

const usage = "usage: codename-server --role api|gateway|worker|signer"

// providerMaterialSocketEnv also enables the worker's provider queue.
const providerMaterialSocketEnv = "CODENAME_PROVIDER_MATERIAL_SOCKET"

var errUsage = errors.New(usage)
var errRoot = errors.New("control plane requires a non-root user")

// Run validates the selected control-plane role before entering its lifecycle.
func Run(ctx context.Context, args []string, output io.Writer) int {
	return RunWithOutput(ctx, args, os.Stdout, output)
}

func RunWithOutput(ctx context.Context, args []string, stdout, output io.Writer) int {
	if len(args) > 0 {
		command, parameters := args[0], args[1:]
		switch command {
		case "init":
			return runInit(ctx, parameters, stdout, output)
		case "keys":
			if len(parameters) > 0 {
				return runSecretKeyCommand(parameters[0], parameters[1:], output)
			}
		case "install":
			return runInstall(ctx, parameters, stdout, output)
		case "status":
			if len(parameters) > 0 && parameters[0] == "--secret-keys" {
				return runSecretKeyStatus(ctx, parameters, output)
			}
			return runStatus(ctx, parameters, stdout, output)
		case "backup":
			return runArchiveCommand(ctx, parameters, output)
		case "upgrade":
			return runUpgrade(ctx, parameters, output)
		case "restore":
			return runRestoreCommand(ctx, parameters, output)
		case "checkpoint":
			return runCheckpointCommand(ctx, parameters, os.Stdin, output)
		}
	}
	role, err := configuration(args, os.Getuid(), os.Geteuid())
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, usage+"\n"+initialSetupUsage+"\n"+keyCommandUsage+"\n"+installUsage+"\n"+restoreUsage+"\n"+restoreTrustUsage+"\n"+upgradeUsage+"\nusage: codename-server status [--socket PATH]")
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}
	return runRole(ctx, output, role)
}

func runRole(ctx context.Context, output io.Writer, role string) int {
	if role == "api" {
		return runAPI(ctx, output)
	}
	path := os.Getenv(roleConfigEnv)
	if path == "" {
		if role == "signer" && (os.Getenv(edgeSignerSocketEnv) != "" || os.Getenv(gatewaySignerSocketEnv) != "" || os.Getenv("CODENAME_DATABASE_DSN_FILE") != "") {
			return runRouteSignerRole(ctx, output)
		}
		if role == "gateway" && os.Getenv(gatewaySignerSocketEnv) != "" {
			return runGatewayRole(ctx, output)
		}
		if os.Getenv("CODENAME_BOOT_SMOKE") == "1" {
			log.WaitForShutdown(ctx, output, role)
			return 0
		}
		path = "/etc/codename/" + role + "/server.json"
	}
	if role == "worker" {
		return runWorkerRole(ctx, output, path)
	}
	if err := runProductRole(ctx, role, path); err != nil && ctx.Err() == nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}
	return 0
}

func runWorkerRole(ctx context.Context, output io.Writer, path string) int {
	err := runProductRole(ctx, "worker", path)
	if ctx.Err() != nil || err == nil {
		return 0
	}
	if errors.Is(err, errSecretKeyPermissions) {
		_, _ = fmt.Fprintln(output, "worker secret key file ownership or mode is invalid")
		return 1
	}
	_, _ = fmt.Fprintln(output, err)
	return 2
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
