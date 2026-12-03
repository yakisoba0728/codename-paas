package ports

import (
	"context"
	"errors"
)

var ErrUnconfiguredPort = errors.New("test port call is unconfigured")

type RepositoryStub struct {
	Tenant  func(context.Context, TenantScope, TxMode, func(context.Context, TenantTx) error) error
	Install func(context.Context, InstallAction, TxMode, func(context.Context, InstallTx) error) error
}

var _ Repository = RepositoryStub{}

func (s RepositoryStub) InTenantTx(ctx context.Context, scope TenantScope, mode TxMode, fn func(context.Context, TenantTx) error) error {
	if s.Tenant == nil || !scope.Valid() || !validMode(mode) || fn == nil {
		return ErrUnconfiguredPort
	}
	return s.Tenant(ctx, scope, mode, fn)
}

func (s RepositoryStub) InInstallTx(ctx context.Context, action InstallAction, mode TxMode, fn func(context.Context, InstallTx) error) error {
	if s.Install == nil || !action.Valid() || !validMode(mode) || fn == nil {
		return ErrUnconfiguredPort
	}
	return s.Install(ctx, action, mode, fn)
}

func validMode(mode TxMode) bool { return mode == ReadOnly || mode == ReadWrite || mode == Revocation }

type DispatcherStub struct {
	Send func(context.Context, DispatchRef) error
	Run  func(context.Context, DispatchHandler) error
}

var _ Dispatcher = DispatcherStub{}

func (s DispatcherStub) Dispatch(ctx context.Context, ref DispatchRef) error {
	if s.Send == nil {
		return ErrUnconfiguredPort
	}
	return s.Send(ctx, ref)
}

func (s DispatcherStub) Consume(ctx context.Context, handler DispatchHandler) error {
	if s.Run == nil || handler == nil {
		return ErrUnconfiguredPort
	}
	return s.Run(ctx, handler)
}

type PlanRegistryStub map[Action]PlanHandler

var _ PlanRegistry = PlanRegistryStub(nil)

func (s PlanRegistryStub) Lookup(action Action) (PlanHandler, bool) {
	handler, found := s[action]
	return handler, found && handler != nil
}
