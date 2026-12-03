//go:build linux

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// RunCloudflared handles one request from the local provider worker.
func RunCloudflared(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) != 0 || os.Geteuid() == 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, 16<<10))
	defer clear(raw)
	var request agentwire.CloudflaredRequest
	defer func() { clear(request.Token) }()
	if err != nil || len(raw) >= 16<<10 || json.Unmarshal(raw, &request) != nil {
		return 2
	}
	response, err := runCloudflared(ctx, request)
	if err != nil || json.NewEncoder(stdout).Encode(response) != nil {
		return 1
	}
	return 0
}

func runCloudflared(ctx context.Context, request agentwire.CloudflaredRequest) (agentwire.CloudflaredResponse, error) {
	engine, err := docker.OpenCloudflared(docker.CloudflaredConfig{Socket: request.Socket, Network: request.Network,
		TokenDirectory: request.TokenDirectory}, agentwire.CloudflaredConnectorID)
	if err != nil {
		return agentwire.CloudflaredResponse{}, err
	}
	defer func() { _ = engine.Close() }()
	if err := engine.Check(ctx); err != nil || request.Action == agentwire.CloudflaredCheck {
		return agentwire.CloudflaredResponse{}, err
	}
	scope := docker.CloudflaredScope{Installation: request.Installation, Organization: request.Organization,
		Server: request.Server, Group: request.Group, Tunnel: request.Tunnel}
	if scope.Installation == (work.ID{}) || scope.Organization == (work.ID{}) || scope.Server == (work.ID{}) ||
		scope.Group == (work.ID{}) || scope.Tunnel == (work.ID{}) {
		return agentwire.CloudflaredResponse{}, errcode.REQ006
	}
	return cloudflaredEffect(ctx, engine, request, scope)
}

func cloudflaredEffect(ctx context.Context, engine *docker.Cloudflared, request agentwire.CloudflaredRequest,
	scope docker.CloudflaredScope) (agentwire.CloudflaredResponse, error) {
	switch request.Action {
	case agentwire.CloudflaredEnsure:
		if request.Version == (work.ID{}) || len(request.Token) == 0 || len(request.Token) > 4096 {
			return agentwire.CloudflaredResponse{}, errcode.REQ006
		}
		return ensureCloudflared(ctx, engine, request, scope)
	case agentwire.CloudflaredStop:
		return agentwire.CloudflaredResponse{}, engine.Stop(ctx, scope, work.ID{})
	case agentwire.CloudflaredKeep:
		if request.Version == (work.ID{}) {
			return agentwire.CloudflaredResponse{}, errcode.REQ006
		}
		return agentwire.CloudflaredResponse{}, engine.Stop(ctx, scope, request.Version)
	default:
		return agentwire.CloudflaredResponse{}, errcode.REQ006
	}
}

func ensureCloudflared(ctx context.Context, engine *docker.Cloudflared, request agentwire.CloudflaredRequest,
	scope docker.CloudflaredScope) (agentwire.CloudflaredResponse, error) {
	token := secretvalue.New(request.Token)
	clear(request.Token)
	defer token.Destroy()
	items, err := engine.Ensure(ctx, scope, request.Version, token)
	var pending interface{ Retryable() bool }
	if errors.As(err, &pending) && pending.Retryable() {
		return agentwire.CloudflaredResponse{Pending: true}, nil
	}
	result := agentwire.CloudflaredResponse{Connectors: make([]agentwire.CloudflaredConnector, 0, len(items))}
	for _, item := range items {
		result.Connectors = append(result.Connectors, agentwire.CloudflaredConnector{ID: item.ID, Current: item.Current})
	}
	return result, err
}
