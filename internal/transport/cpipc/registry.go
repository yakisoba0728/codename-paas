package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	inspectRegistry = "/v1/registry/inspect"
	readSecretKeys  = "/v1/secrets/keys"
)

type RegistryInspector func(context.Context, ports.RegistryInspection) ([]string, error)

type SecretKeyReader func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error)

func StartRegistryInspection(ctx context.Context, endpoint Endpoint, inspect RegistryInspector, keys SecretKeyReader) (*Server, error) {
	if inspect == nil || keys == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{
		inspectRegistry: procedure(func(ctx context.Context, in ports.RegistryInspection) ([]string, error) {
			if !in.Valid() {
				return nil, ErrDenied
			}
			return inspect(ctx, in)
		}),
		readSecretKeys: procedure(func(ctx context.Context, _ struct{}) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			return keys(ctx)
		}),
	})
}

func NewRegistryInspector(endpoint Endpoint) (RegistryInspector, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, in ports.RegistryInspection) ([]string, error) {
		return call[ports.RegistryInspection, []string](ctx, endpoint, inspectRegistry, in)
	}, nil
}

// NewSecretKeyReader returns the worker's active and retired key IDs over role IPC.
func NewSecretKeyReader(endpoint Endpoint) (SecretKeyReader, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return call[struct{}, map[ports.SecretPurpose]ports.SecretKeyIDs](ctx, endpoint, readSecretKeys, struct{}{})
	}, nil
}
