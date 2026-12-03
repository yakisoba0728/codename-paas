package executor

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type BuilderBinder struct {
	Installation work.ID
	Target       work.TargetRef
	Verify       func(context.Context, string, []byte, []byte) error
}

func (b BuilderBinder) Bind(ctx context.Context, envelope *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if _, err := verifyRuntimeWork(ctx, envelope, b.Target, b.Installation, workcodec.ServerTarget, workcodec.BuilderRole, b.Verify); err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	return workcodec.BindRunBuild(envelope)
}
