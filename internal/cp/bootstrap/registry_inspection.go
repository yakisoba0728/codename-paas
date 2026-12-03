package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

// WorkerRegistryInspector only returns validated OCI platform names to the API.
func WorkerRegistryInspector(store *postgres.Store, installation work.ID, keys *secrets.StorageKeyring, outbound ports.Egress) cpipc.RegistryInspector {
	return func(ctx context.Context, in ports.RegistryInspection) (platforms []string, err error) {
		err = store.WithRegistryPullMaterial(ctx, installation, in, func(material postgres.RegistryPullMaterial) error {
			client, err := registry.New(material.Origin, material.Repository, egress.Scoped(outbound, false))
			if err != nil {
				return cpipc.ErrDenied
			}
			// The version is an organization credential even though the inspected app is environment-scoped.
			scope := in.Scope
			scope.ProjectID, scope.EnvironmentID = work.ID{}, work.ID{}
			return keys.WithRegistryPull(scope, material.Version, material.Payload, func(value secretvalue.Value) error {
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

func registryInspectionEndpoint(peerVariable string) (cpipc.Endpoint, error) {
	path, peer := os.Getenv("CODENAME_REGISTRY_INSPECTION_SOCKET"), os.Getenv(peerVariable)
	if path == "" && peer == "" {
		return cpipc.Endpoint{}, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	endpoint := cpipc.Endpoint{Path: path, PeerUID: uint32(uid)}
	if err != nil || endpoint.Validate() != nil {
		return cpipc.Endpoint{}, errAPIConfiguration
	}
	return endpoint, nil
}

func configuredRegistryInspector() (cpipc.RegistryInspector, error) {
	endpoint, err := registryInspectionEndpoint("CODENAME_REGISTRY_INSPECTION_WORKER_UID")
	if err != nil || endpoint.Path == "" {
		return nil, err
	}
	return cpipc.NewRegistryInspector(endpoint)
}

func configuredRegistryWorker(ctx context.Context, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	endpoint, err := registryInspectionEndpoint("CODENAME_REGISTRY_INSPECTION_API_UID")
	if err != nil || endpoint.Path == "" {
		return nil, err
	}
	if _, err := readRegistryKeys(); err != nil {
		return nil, err
	}
	outbound := egress.New()
	return cpipc.StartRegistryInspection(ctx, endpoint, func(ctx context.Context, input ports.RegistryInspection) ([]string, error) {
		keys, err := readRegistryKeys()
		if err != nil {
			return nil, cpipc.ErrDenied
		}
		return WorkerRegistryInspector(store, installation, keys, outbound)(ctx, input)
	})
}

func readRegistryKeys() (*secrets.StorageKeyring, error) {
	if os.Getenv(wrappedKeysEnv) != "" {
		keys, _, err := keyFiles("/etc/codename", os.Geteuid(), 0).workerKeys()
		return keys, err
	}
	masterBytes, err := readAPISecret(os.Getenv("CODENAME_SECRET_MASTER_KEY_FILE"), 16<<10)
	if err != nil {
		return nil, err
	}
	defer clear(masterBytes)
	master := secretvalue.New(bytes.TrimSpace(masterBytes))
	defer master.Destroy()
	wrapped, err := readAPISecret(os.Getenv("CODENAME_REGISTRY_PULL_KEYS_FILE"), 128<<10)
	if err != nil {
		return nil, err
	}
	defer clear(wrapped)
	var keys []secrets.Ciphertext
	if json.Unmarshal(wrapped, &keys) != nil || len(keys) == 0 {
		return nil, errAPIConfiguration
	}
	public, err := secrets.NewPublicKeyring(nil)
	if err != nil {
		return nil, errAPIConfiguration
	}
	return public.Unlock(master, map[ports.SecretPurpose][]secrets.Ciphertext{"registry-pull": keys})
}
