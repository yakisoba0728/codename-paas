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

func TestLatest(t *testing.T) {
	first := time.Unix(100, 0).UTC()
	later := first.Add(time.Second)
	for _, tt := range []struct {
		name   string
		second time.Time
		want   time.Time
	}{
		{"missing timestamp", time.Time{}, first},
		{"older timestamp", first.Add(-time.Second), first},
		{"same instant", first.In(time.FixedZone("fixture", 3600)), first},
		{"newer timestamp", later, later},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Latest(first, tt.second); got != tt.want {
				t.Fatalf("later timestamp = %v, want %v", got, tt.want)
			}
		})
	}
}
