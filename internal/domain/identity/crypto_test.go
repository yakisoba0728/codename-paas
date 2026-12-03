package identity

import (
	"runtime/debug"
	"runtime/metrics"
	"testing"
	"time"
)

func TestPasswordAreaReleasesOnlyAfterTheLatestIdlePeriod(t *testing.T) {
	released := 0
	area := &workArea{idle: time.Hour, release: func() { released++ }}
	t.Cleanup(func() { area.timer.Stop() })
	area.begin()
	area.finish()
	held := area.epoch // the first idle period's timer callback is held back before it checks the state
	area.begin()
	area.expire(held)
	area.finish()
	area.expire(held)
	if released != 0 {
		t.Fatalf("released %d times before the latest derivation stayed idle", released)
	}
	area.expire(area.epoch)
	if released != 1 {
		t.Fatalf("released %d times after the latest idle period, want 1", released)
	}
}

func TestPasswordAreaHoldsDerivationsDuringRelease(t *testing.T) {
	area := &workArea{idle: time.Hour}
	t.Cleanup(func() { area.timer.Stop() })
	began := make(chan struct{})
	area.release = func() {
		go func() {
			area.begin()
			close(began)
		}()
		select {
		case <-began:
			t.Error("a derivation began while the work area was being released")
		case <-time.After(100 * time.Millisecond):
		}
	}
	area.begin()
	area.finish()
	area.expire(area.epoch)
	<-began
	area.finish()
}

func TestIdlePasswordWorkAreaIsReturned(t *testing.T) {
	passwordArea.mu.Lock()
	passwordArea.epoch++ // an idle release left by earlier tests would also free this test's work area
	passwordArea.mu.Unlock()
	debug.FreeOSMemory()
	baseline := residentHeap()
	var idle, returned uint64
	released := make(chan struct{})
	area := &workArea{idle: 10 * time.Millisecond, release: func() {
		idle = residentHeap()
		debug.FreeOSMemory()
		returned = residentHeap()
		close(released)
	}}
	area.derive([]byte("correct horse battery staple"), make([]byte, 16))
	select {
	case <-released:
	case <-time.After(10 * time.Second):
		t.Fatal("the idle Argon2id work area was not released")
	}
	if idle < baseline+48<<20 || returned > baseline+16<<20 {
		t.Fatalf("resident heap %d bytes when idle and %d after release, baseline %d", idle, returned, baseline)
	}
}

func residentHeap() uint64 {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/unused:bytes"}, {Name: "/memory/classes/heap/free:bytes"},
	}
	metrics.Read(samples)
	var resident uint64
	for _, sample := range samples {
		resident += sample.Value.Uint64()
	}
	return resident
}
