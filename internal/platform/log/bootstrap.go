package log

import (
	"context"
	"io"
	"log/slog"

	"github.com/codename-dev/codename/internal/platform/redact"
)

// WaitForShutdown records the lifecycle of a bootstrapped role.
func WaitForShutdown(ctx context.Context, output io.Writer, component string) {
	logger := New(output, slog.LevelInfo, redact.Redactor{})
	logger.Write(ctx, slog.LevelInfo, "bootstrap started", Fields{Component: component, Phase: "started"})
	<-ctx.Done()
	logger.Write(ctx, slog.LevelInfo, "bootstrap stopped", Fields{Component: component, Phase: "stopped"})
}
