package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/codename-dev/codename/internal/platform/log"
	"github.com/codename-dev/codename/internal/platform/validate"
)

const usage = "usage: codename-agent --gateway https://HOST[:PORT]"

var errUsage = errors.New(usage)

// Run validates the outbound gateway origin before entering the agent lifecycle.
func Run(ctx context.Context, args []string, output io.Writer) int {
	if len(args) > 0 && args[0] == "upgrade" {
		return runAgentUpgrade(ctx, args[1:], output)
	}
	if err := validateConfiguration(args); errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, usage)
		return 0
	} else if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}

	runtime, err := openConfiguredRuntime(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}
	defer func() { _ = runtime.Close() }()

	log.WaitForShutdown(ctx, output, "agent")
	return 0
}

func validateConfiguration(args []string) error {
	flags := flag.NewFlagSet("codename-agent", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	gateway := flags.String("gateway", "", "outbound gateway origin")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return flag.ErrHelp
	} else if err != nil || flags.NArg() != 0 {
		return errUsage
	}

	endpoint, err := url.ParseRequestURI(*gateway)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.ForceQuery || endpoint.RawQuery != "" ||
		endpoint.Fragment != "" || strings.HasSuffix(endpoint.Host, ":") || !validPort(endpoint.Port()) {
		return errUsage
	}
	return nil
}

func validPort(raw string) bool {
	if raw == "" {
		return true
	}
	_, err := validate.Port(raw)
	return err == nil
}
