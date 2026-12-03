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
			return runSecretKeyCommand(command, parameters, output)
		case "keys":
			if len(parameters) > 0 {
				return runSecretKeyCommand(parameters[0], parameters[1:], output)
			}
		case "install":
			return runInstall(ctx, parameters, output)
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
		_, _ = fmt.Fprintln(output, usage+"\n"+installUsage+"\n"+restoreUsage+"\n"+restoreTrustUsage+"\n"+upgradeUsage+"\nusage: codename-server status [--socket PATH]")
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
		if role == "signer" && (os.Getenv(edgeSignerSocketEnv) != "" || os.Getenv(gatewaySignerSocketEnv) != "") {
			return runRouteSignerRole(ctx, output)
		}
		if role == "gateway" && os.Getenv(gatewaySignerSocketEnv) != "" {
			return runGatewayRole(ctx, output)
		}
		if role == "worker" && (os.Getenv(backupProbeSocket) != "" || os.Getenv(backupExecutorSocket) != "" ||
			os.Getenv("CODENAME_CHECKPOINT_WORKER_ONLY") == "1" || os.Getenv(providerMaterialSocketEnv) != "" ||
			os.Getenv(edgeCheckSocket) != "") {
			return runWorkerWithProviders(ctx, output, func(ctx context.Context) int { return runWorkerRole(ctx, output) })
		}
		if os.Getenv("CODENAME_BOOT_SMOKE") == "1" {
			log.WaitForShutdown(ctx, output, role)
			return 0
		}
		path = "/etc/codename/" + role + "/server.json"
	}
	if err := runProductRole(ctx, role, path); err != nil && ctx.Err() == nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}
	return 0
}

func runWorkerRole(ctx context.Context, output io.Writer) int {
	if _, err := readWorkerSecretKeys(); errors.Is(err, errSecretKeyPermissions) {
		_, _ = io.WriteString(output, "worker secret key file ownership or mode is invalid\n")
		return 1
	}
	keys := &workerSecretKeys{}
	if os.Getenv(backupProbeSocket) != "" || os.Getenv(backupExecutorSocket) != "" {
		return runBackupWorkerRole(ctx, output, keys)
	}
	return runCheckpointWorkerRole(ctx, output, keys)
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
