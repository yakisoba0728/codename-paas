package ports

import (
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

const MaxLogPageEntries = 64
const MaxLogTextBytes = 16384

// LogPage contains one verified replay page. An empty entry list denotes a gap.
type LogPage struct {
	Organization, Agent, Epoch ID
	TrustGeneration            work.Generation
	Start, End                 int64
	Entries                    []LogLine
	GapReason                  string
}

type LogLine struct {
	Application, Service, Operation ID
	ObservedAt                      time.Time
	Kind, SafeText                  string
}
