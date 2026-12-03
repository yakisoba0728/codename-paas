//go:build !linux

package bootstrap

import (
	"context"
	"io"
	"os"
)

func runWorkerWithProviders(ctx context.Context, output io.Writer, primary func(context.Context) int) int {
	if os.Getenv(providerMaterialSocketEnv) != "" {
		_, _ = io.WriteString(output, "provider worker requires Linux\n")
		return 1
	}
	return primary(ctx)
}
