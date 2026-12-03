package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/codename-dev/codename/internal/agent/bootstrap"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && os.Args[1] == "cloudflared-connector" {
		return bootstrap.RunCloudflared(ctx, os.Args[2:], os.Stdin, os.Stdout)
	}
	return bootstrap.Run(ctx, os.Args[1:], os.Stderr)
}
