package runtime

import (
	"context"
	"errors"
)

var ErrUnconfiguredExecutor = errors.New("test executor call is unconfigured")

type RuntimeExecutorStub struct {
	GetCapabilities func(context.Context, TargetRef) (CapabilitySet, error)
	GetObservation  func(context.Context, TargetRef, ResourceRef) (Observation, error)
	ApplyWork       func(context.Context, VerifiedEnvelope) (Receipt, error)
}

var _ RuntimeExecutor = RuntimeExecutorStub{}

func (s RuntimeExecutorStub) Capabilities(ctx context.Context, target TargetRef) (CapabilitySet, error) {
	if s.GetCapabilities == nil {
		return CapabilitySet{}, ErrUnconfiguredExecutor
	}
	return s.GetCapabilities(ctx, target)
}

func (s RuntimeExecutorStub) Observe(ctx context.Context, target TargetRef, resource ResourceRef) (Observation, error) {
	if s.GetObservation == nil {
		return Observation{}, ErrUnconfiguredExecutor
	}
	return s.GetObservation(ctx, target, resource)
}

func (s RuntimeExecutorStub) Apply(ctx context.Context, envelope VerifiedEnvelope) (Receipt, error) {
	if s.ApplyWork == nil || envelope.Action() == nil {
		return Receipt{}, ErrUnconfiguredExecutor
	}
	return s.ApplyWork(ctx, envelope)
}
