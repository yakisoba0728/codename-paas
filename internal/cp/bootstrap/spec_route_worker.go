package bootstrap

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

type specRouteSource interface {
	ReadSpecRouteWork(context.Context, ports.DispatchNotice) (ports.SpecRouteWork, bool, error)
}

func specRouteDispatch(source specRouteSource, execute ports.SpecRouteExecutor, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		route, found, err := source.ReadSpecRouteWork(ctx, notice)
		if err != nil {
			return err
		}
		if !found {
			return next(ctx, notice)
		}
		if route.RouteID == (ports.ID{}) {
			return nil
		}
		if execute == nil {
			return edgeWorkerPending{}
		}
		return execute(ctx, route)
	}
}

type edgeWorkerPending struct{}

func (edgeWorkerPending) Error() string             { return "edge worker awaits its configured executor" }
func (edgeWorkerPending) RetryAfter() time.Duration { return time.Minute }
