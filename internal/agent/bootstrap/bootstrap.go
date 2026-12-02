package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
)

const usage = "usage: codename-agent --gateway https://HOST[:PORT]"

var errUsage = errors.New(usage)

// Run validates the outbound gateway origin before entering the agent lifecycle.
func Run(ctx context.Context, args []string, output io.Writer) int {
	if err := validateConfiguration(args); errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, usage)
		return 0
	} else if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(output, nil)).With("component", "agent")
	logger.InfoContext(ctx, "bootstrap started", "phase", "started")
	<-ctx.Done()
	logger.InfoContext(ctx, "bootstrap stopped", "phase", "stopped")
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
	port, err := strconv.ParseUint(raw, 10, 16)
	return err == nil && port != 0
}
