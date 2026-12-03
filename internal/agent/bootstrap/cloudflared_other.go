//go:build !linux

package bootstrap

import (
	"context"
	"io"
)

func RunCloudflared(context.Context, []string, io.Reader, io.Writer) int { return 2 }
