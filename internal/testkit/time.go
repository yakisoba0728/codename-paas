package testkit

import (
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/clock"
)

// Clock runs only when the test advances it.
type Clock struct {
	mu     sync.Mutex
	now    time.Time
	timers map[*fakeTimer]time.Time
}

func NewClock(now time.Time) *Clock {
	return &Clock{now: now, timers: make(map[*fakeTimer]time.Time)}
}

func (source *Clock) Now() time.Time {
	source.mu.Lock()
	defer source.mu.Unlock()
	return source.now
}

func (source *Clock) NewTimer(delay time.Duration) clock.Timer {
	source.mu.Lock()
	defer source.mu.Unlock()
	timer := &fakeTimer{source: source, ready: make(chan time.Time, 1)}
	if delay <= 0 {
		timer.ready <- source.now
	} else {
		source.timers[timer] = source.now.Add(delay)
	}
	return timer
}

// Advance moves the fake clock forward and fires due timers once.
func (source *Clock) Advance(delta time.Duration) {
	if delta < 0 {
		panic("cannot move fake clock backward")
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	source.now = source.now.Add(delta)
	for timer, due := range source.timers {
		if !due.After(source.now) {
			delete(source.timers, timer)
			timer.ready <- due
		}
	}
}

type fakeTimer struct {
	source *Clock
	ready  chan time.Time
}

func (timer *fakeTimer) C() <-chan time.Time { return timer.ready }
func (timer *fakeTimer) Stop() bool {
	timer.source.mu.Lock()
	defer timer.source.mu.Unlock()
	_, active := timer.source.timers[timer]
	delete(timer.source.timers, timer)
	return active
}
