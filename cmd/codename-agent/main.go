package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/codename-dev/codename/internal/agent/bootstrap"
	"github.com/codename-dev/codename/internal/transport/clusterverify"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && os.Args[1] == clusterverify.Command {
		if len(os.Args) != 2 || bootstrap.VerifyCluster(ctx, os.Stdin, os.Stdout) != nil {
			return 2
		}
		return 0
	}
	return bootstrap.Run(ctx, os.Args[1:], os.Stderr)
}
