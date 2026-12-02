package testkit

import (
	"errors"
	"slices"
	"sync"
)

var ErrNoIDs = errors.New("test ID source exhausted")

// IDs returns a fixed sequence of IDs instead of obtaining entropy.
type IDs struct {
	mu        sync.Mutex
	remaining []string
}

func NewIDs(sequence ...string) *IDs { return &IDs{remaining: slices.Clone(sequence)} }

func (source *IDs) New() (string, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	if len(source.remaining) == 0 {
		return "", ErrNoIDs
	}
	next := source.remaining[0]
	source.remaining = source.remaining[1:]
	return next, nil
}
