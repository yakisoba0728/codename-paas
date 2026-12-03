package cpipc

import (
	"context"
	"sync"

	"github.com/codename-dev/codename/internal/platform/work"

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
	return serveWithAdmission(ctx, endpoint, registryInspectionHandlers(inspect, keys), true)
}

const registryCallsPerOrg = 4

func registryInspectionHandlers(inspect RegistryInspector, keys SecretKeyReader) map[string]handler {
	var mu sync.Mutex
	inFlight := make(map[work.ID]int)
	count := 0
	keySlots := make(chan struct{}, 1)
	return map[string]handler{
		inspectRegistry: procedure(func(ctx context.Context, in ports.RegistryInspection) ([]string, error) {
			if !in.Valid() {
				return nil, ErrDenied
			}
			org := in.Scope.OrganizationID
			mu.Lock()
			if count >= maxCalls || inFlight[org] >= registryCallsPerOrg {
				mu.Unlock()
				return nil, ErrUnavailable
			}
			count++
			inFlight[org]++
			mu.Unlock()
			defer func() {
				mu.Lock()
				count--
				inFlight[org]--
				if inFlight[org] == 0 {
					delete(inFlight, org)
				}
				mu.Unlock()
			}()
			return inspect(ctx, in)
		}),
		readSecretKeys: procedure(func(ctx context.Context, _ struct{}) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			select {
			case keySlots <- struct{}{}:
				defer func() { <-keySlots }()
				return keys(ctx)
			default:
				return nil, ErrUnavailable
			}
		}),
	}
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
