package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/model"
)

type StreamTarget struct {
	Scope       model.ScopeRef
	Application ID
	Operation   ID
	Release     ID
	Service     string
}

type StreamFilter struct {
	Target      StreamTarget
	IncludeLogs bool
	From        time.Time
	Until       time.Time
}

type StreamBounds struct {
	Floor uint64
	Head  uint64
}

type StreamEntry struct {
	Position  uint64
	Target    StreamTarget
	At        time.Time
	Phase     model.OperationPhase
	Stream    string
	Text      string
	GapReason string
	Lost      bool
	Complete  bool
}

type CommittedStreamSource interface {
	CheckLogSelection(context.Context, StreamTarget) error
	Bounds(context.Context, StreamFilter) (StreamBounds, error)
	Next(context.Context, StreamFilter, uint64, uint64) (StreamEntry, error)
}
