package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	supplyLoad                 = "/v1/sources/operation/read"
	supplyFinalize             = "/v1/sources/operation/finalize"
	registryCollectionConflict = "registry-collection-in-progress"
)

type SupplyHandlers struct {
	Load     func(context.Context, ports.SupplyWorkRef) (*ports.SupplyJob, error)
	Finalize func(context.Context, ports.SupplyResult) (work.ID, error)
}

func StartSupplyIntake(ctx context.Context, endpoint Endpoint, github GitHubLookupHandlers, supply SupplyHandlers) (*Server, error) {
	handlers, err := github.handlers()
	if err != nil || supply.Load == nil || supply.Finalize == nil {
		return nil, ErrConfig
	}
	handlers[supplyLoad], handlers[supplyFinalize] = procedure(supply.Load), procedure(supply.Finalize)
	return serve(ctx, endpoint, handlers)
}

type SupplyClient struct{ endpoint Endpoint }

func NewSupplyClient(endpoint Endpoint) (*SupplyClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &SupplyClient{endpoint: endpoint}, nil
}

func (c *SupplyClient) Load(ctx context.Context, ref ports.SupplyWorkRef) (*ports.SupplyJob, error) {
	return call[ports.SupplyWorkRef, *ports.SupplyJob](ctx, c.endpoint, supplyLoad, ref)
}

func (c *SupplyClient) Finalize(ctx context.Context, report ports.SupplyResult) (work.ID, error) {
	return call[ports.SupplyResult, work.ID](ctx, c.endpoint, supplyFinalize, report)
}
