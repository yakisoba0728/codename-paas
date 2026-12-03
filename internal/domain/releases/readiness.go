package releases

import (
	"slices"
	"time"
)

// The API schema bounds a placement's rollout limits and names no defaults.
// A drain may not outlast the validity of the single envelope that carries it.
const (
	DefaultMinReady          = 10 * time.Second
	DefaultDrainTimeout      = 10 * time.Second
	MaxMinReady              = 600 * time.Second
	MaxDrainTimeout          = 15 * time.Second
	MaxConnectorDrainTimeout = 300 * time.Second
)

// Limits are the approved traffic-gated limits of one placement.
type Limits struct {
	MinReady, DrainTimeout time.Duration
}

func (l Limits) Valid(maxDrain time.Duration) bool {
	return l.MinReady >= 0 && l.MinReady <= MaxMinReady && l.DrainTimeout >= time.Second && l.DrainTimeout <= maxDrain
}

// Readiness is the sustained-readiness rule for one candidate instance.
// Nodes report only while ready, so a silence longer than MaxGap ends the interval.
type Readiness struct {
	Window time.Duration
	MaxGap time.Duration
	Fresh  time.Duration
}

// Sustained reports whether ready reports cover Window without a silence above MaxGap,
// ending within Fresh of now on either side.
func (r Readiness) Sustained(reports []time.Time, now time.Time) bool {
	if r.Window < 0 || r.MaxGap <= 0 || r.Fresh <= 0 || len(reports) == 0 {
		return false
	}
	ordered := slices.Clone(reports)
	slices.SortFunc(ordered, func(a, b time.Time) int { return b.Compare(a) })
	if now.Sub(ordered[0]).Abs() > r.Fresh {
		return false
	}
	start := ordered[0]
	for _, at := range ordered[1:] {
		if start.Sub(at) > r.MaxGap {
			break
		}
		start = at
	}
	return ordered[0].Sub(start) >= r.Window
}
