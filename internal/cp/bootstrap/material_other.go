//go:build !linux

package bootstrap

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/ports"
)

func prepareMaterial(ProviderMaterialSocket, ports.ProviderMaterialIntake) (func(context.Context) error, error) {
	return nil, errors.New("provider material socket requires Linux peer credentials")
}
