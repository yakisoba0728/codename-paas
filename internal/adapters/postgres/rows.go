package postgres

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

var ErrRowsUnavailable = errors.New("postgres row port is not wired")

func (tx *tenantTx) Plans() ports.PlanRows            { return tx }
func (tx *tenantTx) Operations() ports.OperationRows  { return tx }
func (*tenantTx) Trust() ports.TrustRows              { return unavailableRows{} }
func (*tenantTx) Inventory() ports.InventoryRows      { return unavailableRows{} }
func (*tenantTx) Workloads() ports.WorkloadRows       { return unavailableRows{} }
func (*tenantTx) Routes() ports.RouteRows             { return unavailableRows{} }
func (*tenantTx) Observations() ports.ObservationRows { return unavailableRows{} }
func (*tenantTx) Secrets() ports.SecretMetadataRows   { return unavailableRows{} }
func (tx *tenantTx) Outbox() ports.OutboxRows         { return tx }
func (tx *tenantTx) StepLeases() ports.StepLeases     { return tx }

type unavailableRows struct{}

func (unavailableRows) TrustGeneration(context.Context) (work.Generation, error) {
	return 0, ErrRowsUnavailable
}
func (unavailableRows) Target(context.Context, ports.ID) (work.TargetRef, error) {
	return work.TargetRef{}, ErrRowsUnavailable
}
func (unavailableRows) Resource(context.Context, ports.ID) (work.ResourceRef, error) {
	return work.ResourceRef{}, ErrRowsUnavailable
}
func (unavailableRows) Route(context.Context, ports.ID) (runtime.RouteIntent, error) {
	return runtime.RouteIntent{}, ErrRowsUnavailable
}
func (unavailableRows) Observation(context.Context, ports.ID) (runtime.Observation, error) {
	return runtime.Observation{}, ErrRowsUnavailable
}
func (unavailableRows) SecretVersion(context.Context, ports.ID) (ports.SecretVersionRef, error) {
	return ports.SecretVersionRef{}, ErrRowsUnavailable
}
