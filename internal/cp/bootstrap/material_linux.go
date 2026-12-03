//go:build linux

package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func prepareMaterial(config ProviderMaterialSocket, intake ports.ProviderMaterialIntake) (func(context.Context) error, error) {
	listener, err := cpipc.ListenMaterial(config.Path, config.WorkerUID)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		defer func() { _ = listener.Close() }()
		return cpipc.ServeMaterial(ctx, listener, config.WorkerUID, intake)
	}, nil
}
