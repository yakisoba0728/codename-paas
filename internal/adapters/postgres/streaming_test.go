package postgres

import (
	"errors"
	"io"
	"math"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestStreamEntryStopsAtTheUpperBound(t *testing.T) {
	store := &IdentityStore{}
	for _, after := range []uint64{42, math.MaxUint64} {
		item, err := store.NextStreamEntry(t.Context(), ports.StreamFilter{}, after, after)
		if !errors.Is(err, io.EOF) || item != (ports.StreamEntry{}) {
			t.Errorf("entry after %d = %+v, %v, want an empty entry and EOF", after, item, err)
		}
	}
}
