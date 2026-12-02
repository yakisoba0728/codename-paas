package clock

import (
	"testing"
	"time"
)

func TestReal_Timer(t *testing.T) {
	var source Clock = Real{}
	start := source.Now()
	timer := source.NewTimer(0)
	select {
	case when := <-timer.C():
		if when.Before(start) {
			t.Fatal("timer fired before start")
		}
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	case <-time.After(time.Second):
		t.Fatal("timer did not fire")
	}
	if timer.Stop() {
		t.Fatal("stopped spent timer")
	}
	if !source.NewTimer(time.Hour).Stop() {
		t.Fatal("could not stop pending timer")
	}
}
