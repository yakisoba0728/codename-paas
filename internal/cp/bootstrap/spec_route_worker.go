package bootstrap

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

type specRouteSource interface {
	ReadSpecRouteWork(context.Context, ports.DispatchNotice) (ports.SpecRouteWork, bool, error)
}

// RouteWaitReleaser asks the API to unbind a route change whose operation
// failed before any executor took it. The worker holds no right to do so.
type RouteWaitReleaser func(context.Context, ports.RouteWaitRelease) error

func (r RouteWaitReleaser) release(ctx context.Context, notice ports.DispatchNotice) error {
	if r == nil {
		return nil
	}
	return r(ctx, ports.RouteWaitRelease{Organization: notice.OrganizationID, Operation: notice.OperationID})
}

func (r RouteWaitReleaser) afterExecutorWait(record func(context.Context, ports.DispatchNotice) (time.Duration, error),
) func(context.Context, ports.DispatchNotice) (time.Duration, error) {
	return func(ctx context.Context, notice ports.DispatchNotice) (time.Duration, error) {
		delay, err := record(ctx, notice)
		if err != nil || delay != 0 {
			return delay, err
		}
		return 0, r.release(ctx, notice)
	}
}

func specRouteDispatch(source specRouteSource, execute ports.SpecRouteExecutor, release RouteWaitReleaser, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		route, found, err := source.ReadSpecRouteWork(ctx, notice)
		if err != nil {
			return err
		}
		if !found {
			return next(ctx, notice)
		}
		if route.RouteID == (ports.ID{}) {
			// A redelivery after the operation ended retries a release the API did not confirm.
			return release.release(ctx, notice)
		}
		if execute == nil {
			return edgeWorkerPending{}
		}
		return execute(ctx, route)
	}
}

type edgeWorkerPending struct{}

func (edgeWorkerPending) Error() string             { return "edge worker awaits its configured executor" }
func (edgeWorkerPending) ExecutorUnavailable() bool { return true }
