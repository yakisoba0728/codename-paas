package observability

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

// HistorySource converts committed history to validated stream records.
type HistorySource struct {
	ports.StreamHistory
}

func (s HistorySource) Next(ctx context.Context, filter Filter, after, through uint64) (Item, error) {
	entry, err := s.NextStreamEntry(ctx, filter, after, through)
	if err != nil {
		return Item{}, err
	}
	records := Records{}
	switch {
	case entry.Phase != "":
		return records.Progress(entry.Position, entry.Target, entry.At, entry.Phase, nil)
	case entry.GapReason != "":
		reason := UpstreamGap
		if entry.GapReason == string(SpoolGap) {
			reason = SpoolGap
		}
		return records.Gap(entry.Position, entry.Target, entry.At, reason)
	default:
		return records.Log(entry.Position, entry.Target, entry.At, LogKind(entry.LogKind), entry.SafeText, false)
	}
}
