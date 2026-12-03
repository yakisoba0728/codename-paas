//go:build linux

// Package cloudflared invokes the local agent's bounded connector command.
package cloudflared

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const connectorCommand = "cloudflared-connector"

type Agent struct {
	executable execargv.ApprovedExecutable
}

func OpenAgent(path string) (Agent, error) {
	executable, err := execargv.Approve(execargv.Policy{Path: path, Directory: filepath.Dir(path),
		Timeout: 30 * time.Second, MaxOutput: 8192, AllowArgs: func(args []string) bool {
			return slices.Equal(args, []string{connectorCommand})
		}})
	return Agent{executable: executable}, err
}

func (a Agent) Run(ctx context.Context, request agentwire.CloudflaredRequest) (agentwire.CloudflaredResponse, error) {
	var response agentwire.CloudflaredResponse
	raw, err := json.Marshal(request)
	if err != nil {
		return response, errcode.TUN001
	}
	defer clear(raw)
	result, err := a.executable.Run(ctx, raw, connectorCommand)
	if err != nil || json.Unmarshal(result.Stdout, &response) != nil {
		return response, errcode.TUN001
	}
	return response, nil
}
