package ports

import (
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

var ErrStreamComplete = errors.New("operation stream complete")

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

// StreamEntry is a committed stream row before encoding and redaction.
type StreamEntry struct {
	Position   uint64
	Target     StreamTarget
	ObservedAt time.Time
	Lost       bool
	Phase      model.OperationPhase
	StreamType string
	SafeText   string
	GapReason  string
}
