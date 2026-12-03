package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const inspectRegistry = "/v1/registry/inspect"

type RegistryInspector func(context.Context, ports.RegistryInspection) ([]string, error)

func StartRegistryInspection(ctx context.Context, endpoint Endpoint, inspect RegistryInspector) (*Server, error) {
	if inspect == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{inspectRegistry: procedure(func(ctx context.Context, in ports.RegistryInspection) ([]string, error) {
		if !in.Valid() {
			return nil, ErrDenied
		}
		return inspect(ctx, in)
	})})
}

func NewRegistryInspector(endpoint Endpoint) (RegistryInspector, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, in ports.RegistryInspection) ([]string, error) {
		return call[ports.RegistryInspection, []string](ctx, endpoint, inspectRegistry, in)
	}, nil
}
