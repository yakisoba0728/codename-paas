package testkit

import (
	"errors"
	"slices"
	"sync"

	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
)

var ErrNoIDs = errors.New("test ID source exhausted")

// IDs returns a fixed sequence of IDs instead of obtaining entropy.
type IDs struct {
	mu        sync.Mutex
	remaining []work.ID
}

func NewIDs(sequence ...work.ID) *IDs { return &IDs{remaining: slices.Clone(sequence)} }

func (source *IDs) New() (work.ID, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	if len(source.remaining) == 0 {
		return work.ID{}, ErrNoIDs
	}
	next := source.remaining[0]
	source.remaining = source.remaining[1:]
	return next, nil
}

var _ id.IDSource = (*IDs)(nil)
