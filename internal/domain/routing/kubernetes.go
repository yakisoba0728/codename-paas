package routing

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// KubernetesRoutes consumes a signed route action. Recovery schedules a fresh
// fenced rollout of the previous observed revision through the normal work path.
type KubernetesRoutes struct {
	Executor runtime.RuntimeExecutor
	Confirm  func(context.Context, RouteSpec) error
	Recover  func(context.Context, RouteSpec, runtime.ID) error
}

func (r KubernetesRoutes) Apply(ctx context.Context, authority Authority, spec RouteSpec, prior runtime.ID, envelope runtime.VerifiedEnvelope) error {
	plan, err := Authorize(ctx, authority, spec, time.Now())
	if err != nil {
		return err
	}
	action, err := plan.KubernetesAction()
	signed, ok := envelope.Action().(runtime.KubernetesRoute)
	if err != nil || !ok || signed != action || envelope.Target() != spec.Target ||
		envelope.Key().InstallationID != spec.Installation || envelope.Key().OrganizationID != spec.Organization ||
		r.Executor == nil || r.Confirm == nil || (prior != (runtime.ID{}) && r.Recover == nil) {
		return errcode.ROUTE002
	}
	receipt, err := r.Executor.Apply(ctx, envelope)
	if receipt.Outcome == runtime.OutcomeObserved && err == nil {
		err = r.Confirm(ctx, spec)
		if err == nil {
			return nil
		}
	}
	if err == nil {
		err = errcode.ROUTE002
	}
	if prior == (runtime.ID{}) || receipt.Outcome == runtime.OutcomeRejected {
		return err
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	return errors.Join(err, r.Recover(cleanup, spec, prior))
}
