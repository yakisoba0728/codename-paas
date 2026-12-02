package testkit

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestClock_AdvanceAndStop(t *testing.T) {
	start := time.Unix(100, 0)
	source := NewClock(start)
	immediate := source.NewTimer(0)
	due := source.NewTimer(time.Second)
	stopped := source.NewTimer(time.Second)
	if !stopped.Stop() || stopped.Stop() || immediate.Stop() || !start.Equal(<-immediate.C()) {
		t.Fatal("incorrect immediate or stopped timer state")
	}
	source.Advance(time.Millisecond)
	select {
	case <-due.C():
		t.Fatal("timer fired early")
	default:
	}
	source.Advance(time.Second)
	if !source.Now().Equal(start.Add(time.Second+time.Millisecond)) || !start.Add(time.Second).Equal(<-due.C()) ||
		due.Stop() {
		t.Fatal("incorrect clock or timer after advancing")
	}
	select {
	case <-stopped.C():
		t.Fatal("stopped timer fired")
	default:
	}
}

func TestIDs_SequenceAndExhaustion(t *testing.T) {
	values := []work.ID{{1}, {2}}
	source := NewIDs(values...)
	values[0] = work.ID{3}
	for _, want := range []work.ID{{1}, {2}} {
		if got, err := source.New(); err != nil || got != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	if _, err := source.New(); !errors.Is(err, ErrNoIDs) {
		t.Fatalf("exhausted ID source: %v", err)
	}
}
