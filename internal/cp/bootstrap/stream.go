package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/ports"
)

type streamSource struct{ *postgres.IdentityStore }

func (s streamSource) Bounds(ctx context.Context, filter observability.Filter) (observability.Bounds, error) {
	return s.IdentityStore.Bounds(ctx, ports.StreamFilter(filter))
}

func (s streamSource) Next(ctx context.Context, filter observability.Filter, after, through uint64) (observability.Item, error) {
	row, err := s.IdentityStore.Next(ctx, ports.StreamFilter(filter), after, through)
	if err != nil {
		return observability.Item{}, err
	}
	records := observability.Records{}
	switch {
	case row.Lost:
		return observability.Item{}, observability.ErrRetention
	case row.Phase != "":
		return records.Progress(row.Position, row.Target, row.ObservedAt, row.Phase, nil)
	case row.GapReason != "" && after < row.Position-1:
		reason := observability.UpstreamGap
		if row.GapReason == string(observability.SpoolGap) {
			reason = observability.SpoolGap
		}
		return records.Gap(row.Position-1, row.Target, row.ObservedAt, reason)
	default:
		return records.Log(row.Position, row.Target, row.ObservedAt, observability.LogKind(row.StreamType), row.SafeText, false)
	}
}
