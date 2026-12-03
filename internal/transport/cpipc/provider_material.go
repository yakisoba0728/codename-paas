package cpipc

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const acceptMaterial = "/v1/provider-material/accept"
const finalizeTunnel = "/v1/provider-material/finalize-tunnel"

type tunnelFinalization struct {
	Organization ports.ID
	Operation    ports.OperationID
}

type materialRequest struct {
	Step     ports.ApprovedStepRef
	Material ports.SealedProviderMaterial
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
		version, err := intake.AcceptIssued(ctx, req.Step, req.Material)
		if errors.Is(err, errcode.SECRET001) {
			return ports.SecretVersionRef{}, ErrDenied
		}
		return version, err
	}
	handlers := map[string]handler{acceptMaterial: procedure(accept)}
	if finalizer, ok := intake.(ports.ProviderTunnelFinalizer); ok {
		handlers[finalizeTunnel] = procedure(func(ctx context.Context, req tunnelFinalization) (bool, error) {
			err := finalizer.FinalizeTunnel(ctx, req.Organization, req.Operation)
			return err == nil, err
		})
	}
	return serve(ctx, endpoint, handlers)
}

func (c *MaterialClient) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, material ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	version, err := call[materialRequest, ports.SecretVersionRef](ctx, c.endpoint, acceptMaterial, materialRequest{Step: step, Material: material})
	if errors.Is(err, ErrDenied) {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	if err != nil || version != material.Version {
		return ports.SecretVersionRef{}, UnconfirmedAcceptance{}
	}
	return version, nil
}

func (c *MaterialClient) FinalizeTunnel(ctx context.Context, organization ports.ID, operation ports.OperationID) error {
	ok, err := call[tunnelFinalization, bool](ctx, c.endpoint, finalizeTunnel,
		tunnelFinalization{Organization: organization, Operation: operation})
	if err != nil || !ok {
		return UnconfirmedAcceptance{}
	}
	return nil
}
