package clock

import "time"

// Clock is the time source for deadline and elapsed-time calculations.
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

// Timer can be stopped when its wait is canceled.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Real uses wall time and retains Go's monotonic clock reading.
type Real struct{}

func (Real) Now() time.Time { return time.Now() }

func (Real) NewTimer(delay time.Duration) Timer { return timer{time.NewTimer(delay)} }

type timer struct{ *time.Timer }

func (t timer) C() <-chan time.Time { return t.Timer.C }

// Latest returns the later timestamp, keeping first if both represent the same instant.
func Latest(first, second time.Time) time.Time {
	if second.After(first) {
		return second
	}
	return first
}
