package identity

import (
	"bytes"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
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

// QR-11 samples the API ten seconds after a setup and a login, and allows it 16 MiB over its cold start.
func TestPasswordWorkAreasReturnAfterUse(t *testing.T) {
	const allowed, sampledAfter = 16 << 20, 10 * time.Second
	password := secretvalue.New([]byte("correct horse battery staple"))
	defer password.Destroy()
	var phc string
	for _, use := range []struct {
		name   string
		derive func() bool
	}{
		{"setup", func() (ok bool) {
			var err error
			phc, err = passwordHash(password)
			return err == nil
		}},
		{"login", func() bool { return verifyPassword(password, phc) }},
	} {
		debug.FreeOSMemory()
		baseline := residentHeap()
		if !use.derive() {
			t.Fatalf("%s: the derivation failed", use.name)
		}
		if used := residentHeap(); used < baseline+48<<20 {
			t.Fatalf("%s: resident heap %d bytes after use, baseline %d: the work area was not resident", use.name, used, baseline)
		}
		deadline := time.Now().Add(sampledAfter)
		for residentHeap() > baseline+allowed {
			if time.Now().After(deadline) {
				t.Fatalf("%s: resident heap %d bytes %s after use, baseline %d", use.name, residentHeap(), sampledAfter, baseline)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// Every derivation holds a D-047 slot, so the work areas alive at once stay within slots × passwordMemory.
func TestPasswordDerivationsStayWithinSlots(t *testing.T) {
	password := secretvalue.New([]byte("correct horse battery staple"))
	defer password.Destroy()
	key := secretvalue.New(bytes.Repeat([]byte{'K'}, secretSize))
	defer key.Destroy()
	s, err := New(slotStore{}, attemptClock{now: time.Now()}, id.Random{}, work.ID{1}, key)
	if err != nil {
		t.Fatal(err)
	}
	classes := []chan struct{}{s.loginWork, s.accountWork, s.passwordWork}
	slots := 0
	for _, class := range classes {
		slots += cap(class)
	}
	stop, peak := make(chan struct{}), make(chan int)
	go func() {
		most := 0
		for {
			passwordArea.mu.Lock()
			most = max(most, passwordArea.active)
			passwordArea.mu.Unlock()
			select {
			case <-stop:
				peak <- most
				return
			case <-time.After(200 * time.Microsecond):
			}
		}
	}()
	var callers sync.WaitGroup
	for _, class := range classes {
		for range slots {
			callers.Go(func() {
				// The dummy record refuses every password after a full derivation.
				if err := s.checkPassword(t.Context(), class, User{}, password); errcode.Of(err) != errcode.AUTH001 {
					t.Error(err)
				}
			})
		}
	}
	callers.Wait()
	close(stop)
	if most := <-peak; most < 2 || most > slots {
		t.Fatalf("%d derivations ran at once, want more than one and at most the %d slots", most, slots)
	}
}

type slotStore struct{ Store }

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
