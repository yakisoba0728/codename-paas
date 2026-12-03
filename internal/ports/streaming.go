package ports

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

var (
	ErrStreamRetention = errors.New("stream position outside retention")
	ErrStreamComplete  = errors.New("operation stream complete")
)

type StreamTarget struct {
	Scope       model.ScopeRef
	Application work.ID
	Operation   work.ID
	Release     work.ID
	Service     string
}

type StreamFilter struct {
	Target      StreamTarget
	IncludeLogs bool
	From        time.Time
	Until       time.Time
}

type StreamBounds struct {
	// Floor is the position immediately before the first retained record.
	Floor uint64
	Head  uint64
}

// StreamEntry is committed history before conversion to a public stream record.
type StreamEntry struct {
	Position  uint64
	Target    StreamTarget
	At        time.Time
	Phase     model.OperationPhase
	GapReason string
	LogKind   string
	SafeText  string
}

type StreamHistory interface {
	CheckLogSelection(context.Context, StreamTarget) error
	Bounds(context.Context, StreamFilter) (StreamBounds, error)
	// NextStreamEntry returns io.EOF when no matching entry is currently available.
	NextStreamEntry(ctx context.Context, filter StreamFilter, after, through uint64) (StreamEntry, error)
}
