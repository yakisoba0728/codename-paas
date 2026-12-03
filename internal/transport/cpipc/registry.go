package cpipc

import (
	"context"
	"maps"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	inspectRegistry   = "/v1/registry/inspect"
	checkRegistryKeys = "/v1/registry/keys/check"
)

type RegistryInspector func(context.Context, ports.RegistryInspection) ([]string, error)

type registryRequest struct {
	Inspection ports.RegistryInspection
	KeyIDs     map[ports.SecretPurpose]string
}

func StartRegistryInspection(ctx context.Context, endpoint Endpoint, inspect RegistryInspector, keyIDs map[ports.SecretPurpose]string) (*Server, error) {
	if inspect == nil || len(keyIDs) == 0 {
		return nil, ErrConfig
	}
	active := maps.Clone(keyIDs)
	return serve(ctx, endpoint, map[string]handler{
		inspectRegistry: procedure(func(ctx context.Context, in registryRequest) ([]string, error) {
			if !in.Inspection.Valid() || !maps.Equal(active, in.KeyIDs) {
				return nil, ErrDenied
			}
			return inspect(ctx, in.Inspection)
		}),
		checkRegistryKeys: procedure(func(_ context.Context, ids map[ports.SecretPurpose]string) (bool, error) {
			if !maps.Equal(active, ids) {
				return false, ErrDenied
			}
			return true, nil
		}),
	})
}

func NewRegistryInspector(endpoint Endpoint, ids map[ports.SecretPurpose]string) (RegistryInspector, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	active := maps.Clone(ids)
	return func(ctx context.Context, in ports.RegistryInspection) ([]string, error) {
		return call[registryRequest, []string](ctx, endpoint, inspectRegistry, registryRequest{Inspection: in, KeyIDs: active})
	}, nil
}

// CheckRegistryKeyring compares public key IDs without sharing either role's files.
func CheckRegistryKeyring(ctx context.Context, endpoint Endpoint, ids map[ports.SecretPurpose]string) error {
	if err := endpoint.Validate(); err != nil {
		return err
	}
	match, err := call[map[ports.SecretPurpose]string, bool](ctx, endpoint, checkRegistryKeys, ids)
	if err != nil {
		return err
	}
	if !match {
		return ErrDenied
	}
	return nil
}
