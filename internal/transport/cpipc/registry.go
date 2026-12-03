package cpipc

import (
	"context"
	"maps"
	"sync"

	"github.com/codename-dev/codename/internal/platform/work"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	inspectRegistry  = "/v1/registry/inspect"
	readSecretKeys   = "/v1/secrets/keys"
	reloadSecretKeys = "/v1/secrets/keys/reload"
)

type RegistryInspector func(context.Context, ports.RegistryInspection) ([]string, error)

type SecretKeyReader func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error)

// SecretKeyComparer sends the key IDs the API seals with along with a worker key read.
type SecretKeyComparer func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error)

type secretKeyRequest struct {
	// APIKeyIDs replaces the recorded API key IDs. Reads without it keep them.
	APIKeyIDs map[ports.SecretPurpose]string `json:"api_key_ids,omitzero"`
}

// StartRegistryInspection serves registry inspection and the worker's key IDs.
// read reports the loaded IDs. reload rereads the key files first and is used
// only by the local root rotation.
func StartRegistryInspection(ctx context.Context, endpoint Endpoint, inspect RegistryInspector, read, reload SecretKeyReader) (*Server, error) {
	if inspect == nil || read == nil || reload == nil {
		return nil, ErrConfig
	}
	return serveWithRequestLimit(ctx, endpoint, registryInspectionHandlers(inspect, read, reload), maxBody, true)
}

const registryCallsPerOrg = 4

func registryInspectionHandlers(inspect RegistryInspector, read, reload SecretKeyReader) map[string]handler {
	var mu sync.Mutex
	inFlight := make(map[work.ID]int)
	count := 0
	keys := &secretKeyIDs{slot: make(chan struct{}, 1)}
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
		readSecretKeys:   keys.handler(read),
		reloadSecretKeys: keys.handler(reload),
	}
}

// secretKeyIDs serves key ID requests one at a time and keeps the IDs the API
// last reported, which mark the active keys it has adopted.
type secretKeyIDs struct {
	slot    chan struct{}
	adopted map[ports.SecretPurpose]string
}

func (s *secretKeyIDs) handler(keys SecretKeyReader) handler {
	return procedure(func(ctx context.Context, in secretKeyRequest) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		select {
		case s.slot <- struct{}{}:
			defer func() { <-s.slot }()
		case <-ctx.Done():
			return nil, ErrUnavailable
		}
		ids, err := keys(ctx)
		if err != nil {
			return nil, err
		}
		if in.APIKeyIDs != nil {
			s.adopted = in.APIKeyIDs
		}
		confirmed := maps.Clone(ids)
		for purpose, id := range confirmed {
			id.APIConfirmed = id.Active != "" && s.adopted[purpose] == id.Active
			confirmed[purpose] = id
		}
		return confirmed, nil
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

// NewSecretKeyReader returns the worker's loaded key IDs over role IPC.
func NewSecretKeyReader(endpoint Endpoint) (SecretKeyReader, error) {
	return newSecretKeyReader(endpoint, readSecretKeys)
}

// NewSecretKeyReloader asks the worker to reread its key files and returns the
// key IDs it adopted.
func NewSecretKeyReloader(endpoint Endpoint) (SecretKeyReader, error) {
	return newSecretKeyReader(endpoint, reloadSecretKeys)
}

func newSecretKeyReader(endpoint Endpoint, method string) (SecretKeyReader, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return call[secretKeyRequest, map[ports.SecretPurpose]ports.SecretKeyIDs](ctx, endpoint, method, secretKeyRequest{})
	}, nil
}

// NewSecretKeyComparer reads the worker's key IDs and records the IDs the API
// seals with, so that later reads report whether the API adopted each active key.
func NewSecretKeyComparer(endpoint Endpoint) (SecretKeyComparer, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, apiKeyIDs map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return call[secretKeyRequest, map[ports.SecretPurpose]ports.SecretKeyIDs](ctx, endpoint, readSecretKeys, secretKeyRequest{APIKeyIDs: apiKeyIDs})
	}, nil
}
