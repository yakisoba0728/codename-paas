package cpipc

import (
	"context"
	"maps"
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

// SecretKeyComparer sends the API's active key IDs with a worker key read.
type SecretKeyComparer func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error)

type secretKeyRequest struct {
	APIKeyIDs map[ports.SecretPurpose]string `json:"api_key_ids,omitempty"`
}

func StartRegistryInspection(ctx context.Context, endpoint Endpoint, inspect RegistryInspector, keys SecretKeyReader) (*Server, error) {
	if inspect == nil || keys == nil {
		return nil, ErrConfig
	}
	return serveWithRequestLimit(ctx, endpoint, registryInspectionHandlers(inspect, keys), maxBody, true)
}

const registryCallsPerOrg = 4

func registryInspectionHandlers(inspect RegistryInspector, keys SecretKeyReader) map[string]handler {
	var mu sync.Mutex
	inFlight := make(map[work.ID]int)
	count := 0
	keySlot := make(chan struct{}, 1)
	var adopted map[ports.SecretPurpose]string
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
		readSecretKeys: procedure(func(ctx context.Context, in secretKeyRequest) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			select {
			case keySlot <- struct{}{}:
				defer func() { <-keySlot }()
			case <-ctx.Done():
				return nil, ErrUnavailable
			}
			ids, err := keys(ctx)
			if err != nil {
				return nil, err
			}
			if in.APIKeyIDs != nil {
				adopted = in.APIKeyIDs
			}
			confirmed := maps.Clone(ids)
			for purpose, id := range confirmed {
				id.APIConfirmed = id.Active != "" && adopted[purpose] == id.Active
				confirmed[purpose] = id
			}
			return confirmed, nil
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
	compare, err := NewSecretKeyComparer(endpoint)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return compare(ctx, nil)
	}, nil
}

// NewSecretKeyComparer reads the worker's key IDs and records the API's active
// IDs so that later reads report whether the API has adopted each active key.
func NewSecretKeyComparer(endpoint Endpoint) (SecretKeyComparer, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, apiKeyIDs map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return call[secretKeyRequest, map[ports.SecretPurpose]ports.SecretKeyIDs](ctx, endpoint, readSecretKeys, secretKeyRequest{APIKeyIDs: apiKeyIDs})
	}, nil
}
