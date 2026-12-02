package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return bootstrap.Run(ctx, os.Args[1:], os.Stderr)
}
