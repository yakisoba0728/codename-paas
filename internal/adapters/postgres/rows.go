package postgres

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

var ErrRowsUnavailable = errors.New("postgres row port is not wired")

func (*tenantTx) Plans() ports.PlanRows               { return unavailableRows{} }
func (*tenantTx) Operations() ports.OperationRows     { return unavailableRows{} }
func (*tenantTx) Trust() ports.TrustRows              { return unavailableRows{} }
func (*tenantTx) Inventory() ports.InventoryRows      { return unavailableRows{} }
func (*tenantTx) Workloads() ports.WorkloadRows       { return unavailableRows{} }
func (*tenantTx) Routes() ports.RouteRows             { return unavailableRows{} }
func (*tenantTx) Observations() ports.ObservationRows { return unavailableRows{} }
func (*tenantTx) Secrets() ports.SecretMetadataRows   { return unavailableRows{} }
func (*tenantTx) Outbox() ports.OutboxRows            { return unavailableRows{} }
func (*tenantTx) StepLeases() ports.StepLeases        { return unavailableRows{} }

type unavailableRows struct{}

func (unavailableRows) GetForApply(context.Context, ports.PlanID) (ports.ChangePlan, error) {
	return ports.ChangePlan{}, ErrRowsUnavailable
}
func (unavailableRows) Insert(context.Context, ports.ChangePlan) error { return ErrRowsUnavailable }
func (unavailableRows) Consume(context.Context, ports.ConsumeEvidence) error {
	return ErrRowsUnavailable
}
func (unavailableRows) Get(context.Context, ports.OperationID) (ports.Operation, error) {
	return ports.Operation{}, ErrRowsUnavailable
}
func (unavailableRows) InsertAuthorized(context.Context, ports.AuthorizedOperation) error {
	return ErrRowsUnavailable
}
func (unavailableRows) SetPhase(context.Context, ports.OperationID, ports.LeaseFence, ports.PhaseChange) error {
	return ErrRowsUnavailable
}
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
func (unavailableRows) InsertNotice(context.Context, ports.DispatchNotice) error {
	return ErrRowsUnavailable
}
func (unavailableRows) Acquire(context.Context, ports.StepKey) (ports.LeaseFence, error) {
	return ports.LeaseFence{}, ErrRowsUnavailable
}
func (unavailableRows) Renew(context.Context, ports.LeaseFence) (ports.LeaseFence, error) {
	return ports.LeaseFence{}, ErrRowsUnavailable
}
func (unavailableRows) Complete(context.Context, ports.LeaseFence, ports.StepReceipt) error {
	return ErrRowsUnavailable
}
