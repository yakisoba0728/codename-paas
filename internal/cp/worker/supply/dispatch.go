package supply

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Intake interface {
	Load(context.Context, ports.SupplyWorkRef) (*ports.SupplyJob, error)
	Finalize(context.Context, ports.SupplyResult) (work.ID, error)
}

type Effects struct {
	Build          func(context.Context, ports.SupplyJob) (work.ID, error)
	OCI            func(context.Context, ports.SupplyJob) (ports.OCIApproval, error)
	RejectConflict func(context.Context, ports.SupplyWorkRef) error
}

func (effects Effects) Dispatch(intake Intake, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		if next == nil || intake == nil {
			return errcode.REQ006
		}
		if notice.Step != 1 {
			return next(ctx, notice)
		}
		ref := ports.SupplyWorkRef{Organization: notice.OrganizationID, Operation: notice.OperationID, TrustGeneration: notice.TrustGeneration}
		job, err := intake.Load(ctx, ref)
		if err != nil {
			return err
		}
		if job == nil {
			return next(ctx, notice)
		}
		if job.Ref != ref || job.Scope.OrganizationID != ref.Organization {
			return errcode.WORK001
		}
		if job.Ready {
			return nil
		}
		result, err := effects.execute(ctx, *job)
		if err != nil {
			return err
		}
		_, err = intake.Finalize(ctx, result)
		if errors.Is(err, errcode.RES002) && effects.RejectConflict != nil {
			return effects.RejectConflict(ctx, ref)
		}
		return err
	}
}

func (effects Effects) execute(ctx context.Context, job ports.SupplyJob) (ports.SupplyResult, error) {
	result := ports.SupplyResult{Ref: job.Ref, VerifiedBuild: job.VerifiedBuild}
	if job.Source.Git != nil {
		if result.VerifiedBuild != (work.ID{}) {
			return result, nil
		}
		if effects.Build == nil {
			return result, errcode.RUN001
		}
		evidence, err := effects.Build(ctx, job)
		if err == nil && evidence == (work.ID{}) {
			err = errcode.WORK001
		}
		result.VerifiedBuild = evidence
		return result, err
	}
	if effects.OCI == nil {
		return result, errcode.RUN001
	}
	proof, err := effects.OCI(ctx, job)
	result.OCI = &proof
	return result, err
}
