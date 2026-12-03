package cpipc

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const acceptMaterial = "/v1/provider-material/accept"

type materialRequest struct {
	Step   ports.ApprovedStepRef
	Sealed ports.SealedValue
}

type UnconfirmedAcceptance struct{}

func (UnconfirmedAcceptance) Error() string        { return "provider material acceptance unconfirmed" }
func (UnconfirmedAcceptance) OutcomeUnknown() bool { return true }

type MaterialClient struct{ endpoint Endpoint }

var _ ports.ProviderMaterialIntake = (*MaterialClient)(nil)

func NewMaterialClient(endpoint Endpoint) (*MaterialClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &MaterialClient{endpoint}, nil
}

func StartMaterial(ctx context.Context, endpoint Endpoint, intake ports.ProviderMaterialIntake) (*Server, error) {
	if intake == nil {
		return nil, ErrConfig
	}
	accept := func(ctx context.Context, req materialRequest) (ports.SecretVersionRef, error) {
		version, err := intake.AcceptIssued(ctx, req.Step, ports.SealedProviderMaterial{Sealed: req.Sealed})
		if errors.Is(err, errcode.SECRET001) {
			return ports.SecretVersionRef{}, ErrDenied
		}
		return version, err
	}
	return serve(ctx, endpoint, map[string]handler{acceptMaterial: procedure(accept)})
}

func (c *MaterialClient) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, material ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	version, err := call[materialRequest, ports.SecretVersionRef](ctx, c.endpoint, acceptMaterial, materialRequest{Step: step, Sealed: material.Sealed})
	if errors.Is(err, ErrDenied) {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	if err != nil || version != material.Version {
		return ports.SecretVersionRef{}, UnconfirmedAcceptance{}
	}
	return version, nil
}
