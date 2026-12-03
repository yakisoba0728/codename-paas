package executor

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type TunnelConnectorBinder struct {
	Target       runtime.TargetRef
	Installation work.ID
	Verify       func(context.Context, string, []byte, []byte) error
}

func (b TunnelConnectorBinder) Bind(ctx context.Context, envelope *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if b.Target.Kind != work.RuntimeDocker {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	if _, err := verifyRuntimeWork(ctx, envelope, b.Target, b.Installation, workcodec.ServerTarget, workcodec.EdgeRole, b.Verify); err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	return workcodec.BindTunnelConnector(envelope)
}
