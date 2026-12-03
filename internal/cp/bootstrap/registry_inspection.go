package bootstrap

import (
	"context"
	"errors"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

// WorkerRegistryInspector only returns validated OCI platform names to the API.
func WorkerRegistryInspector(store *postgres.Store, installation work.ID, keys *secrets.StorageKeyring, outbound ports.Egress) cpipc.RegistryInspector {
	return workerRegistryInspector(store, installation, func() *secrets.StorageKeyring { return keys }, outbound)
}

func workerRegistryInspector(store *postgres.Store, installation work.ID, current func() *secrets.StorageKeyring, outbound ports.Egress) cpipc.RegistryInspector {
	return func(ctx context.Context, in ports.RegistryInspection) (platforms []string, err error) {
		keys := current()
		if keys == nil {
			return nil, cpipc.ErrUnavailable
		}
		err = store.WithRegistryPullMaterial(ctx, installation, in, func(material postgres.RegistryPullMaterial) error {
			return useRegistryPull(in.Scope, material, keys, outbound, func(client *registry.Client, value secretvalue.Value) error {
				platforms, err = client.Platforms(ctx, in.Digest, value)
				return err
			})
		})
		switch {
		case err == nil:
			return platforms, nil
		case ctx.Err() != nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return nil, cpipc.ErrUnavailable
		default:
			return nil, cpipc.ErrDenied
		}
	}
}

func useRegistryPull(scope model.ScopeRef, material postgres.RegistryPullMaterial, keys *secrets.StorageKeyring,
	outbound ports.Egress, use func(*registry.Client, secretvalue.Value) error) error {
	client, err := registry.New(material.Origin, material.Repository, egress.Scoped(outbound, false))
	if err != nil {
		return err
	}
	// The credential belongs to the organization even when the app is environment-scoped.
	scope.ProjectID, scope.EnvironmentID = work.ID{}, work.ID{}
	return keys.WithRegistryPull(scope, material.Version, material.Payload, func(value secretvalue.Value) error {
		return use(client, value)
	})
}

func registryInspectionEndpoint(peerVariable, fallbackVariable string) (cpipc.Endpoint, error) {
	path, peer := os.Getenv("CODENAME_REGISTRY_INSPECTION_SOCKET"), os.Getenv(peerVariable)
	if path == "" && peer == "" {
		return cpipc.Endpoint{}, nil
	}
	if peer == "" {
		peer = os.Getenv(fallbackVariable)
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	endpoint := cpipc.Endpoint{Path: path, PeerUID: uint32(uid)}
	if err != nil || endpoint.Validate() != nil {
		return cpipc.Endpoint{}, errAPIConfiguration
	}
	return endpoint, nil
}

func registryWorkerEndpoint() (cpipc.Endpoint, error) {
	return registryInspectionEndpoint("CODENAME_REGISTRY_INSPECTION_WORKER_UID", "CODENAME_WORKER_UID")
}

func configuredRegistryInspector() (cpipc.RegistryInspector, cpipc.SecretKeyComparer, error) {
	endpoint, err := registryWorkerEndpoint()
	if err != nil || endpoint.Path == "" {
		return nil, nil, err
	}
	inspect, err := cpipc.NewRegistryInspector(endpoint)
	if err != nil {
		return nil, nil, err
	}
	keys, err := cpipc.NewSecretKeyComparer(endpoint)
	return inspect, keys, err
}

func configuredSecretKeyReader() (cpipc.SecretKeyReader, error) {
	endpoint, err := registryWorkerEndpoint()
	if err != nil || endpoint.Path == "" {
		return nil, err
	}
	return cpipc.NewSecretKeyReader(endpoint)
}

func configuredRegistryWorker(ctx context.Context, store *postgres.Store, installation work.ID, keys *workerSecretKeys) (*cpipc.Server, error) {
	endpoint, err := registryInspectionEndpoint("CODENAME_REGISTRY_INSPECTION_API_UID", "CODENAME_API_UID")
	if err != nil || endpoint.Path == "" {
		return nil, err
	}
	return cpipc.StartRegistryInspection(ctx, endpoint, workerRegistryInspector(store, installation, keys.current.Load, egress.New()), keys.ids, keys.reload)
}

func loadWorkerSecretKeys(ctx context.Context, store *postgres.Store, installation work.ID, keys *workerSecretKeys) error {
	keys.record = func(ctx context.Context, ids map[ports.SecretPurpose]ports.SecretKeyIDs) ([]ports.SecretPurpose, error) {
		return store.RecordStorageKeyHistory(ctx, installation, ids)
	}
	_, err := keys.reload(ctx)
	if errors.Is(err, errSecretKeyPermissions) {
		return err
	}
	return nil
}
