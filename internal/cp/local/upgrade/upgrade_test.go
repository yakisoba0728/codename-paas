//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/update"
)

const (
	priorVersion = "v1.0.0"
	nextVersion  = "v1.1.0"
)

var errInjected = errors.New("injected failure")

type trial struct {
	steps   []string
	events  []Audit
	journal Journal
	active  string
	failure string
	locked  bool
}

func (t *trial) collect(event string) error {
	t.steps = append(t.steps, event)
	if event == t.failure {
		t.failure = ""
		return errInjected
	}
	return nil
}

func (t *trial) Step(_ context.Context, event, _ string) error { return t.collect(event) }
func (t *trial) ActiveDigest() ([sha256.Size]byte, error) {
	return sha256.Sum256([]byte(t.active)), nil
}
func (t *trial) Activate(binary []byte) error {
	t.active = string(binary)
	return t.collect("activate")
}
func (t *trial) Load() (Journal, error)               { return t.journal, nil }
func (t *trial) Save(j Journal) error                 { t.journal = j; return nil }
func (t *trial) Locked(context.Context) (bool, error) { return t.locked, nil }
func (t *trial) Begin(_ context.Context, audit Audit, resume bool) error {
	if resume != t.locked {
		return ErrLocked
	}
	t.locked = true
	t.events = append(t.events, audit)
	return nil
}
func (t *trial) Finish(_ context.Context, audit Audit, locked bool) error {
	t.locked = locked
	t.events = append(t.events, audit)
	return nil
}

func (t *trial) Reject(_ context.Context, audit Audit) error {
	t.events = append(t.events, audit)
	return nil
}

type releaseStub struct{ release update.Release }

func (r releaseStub) Latest() update.Release { return r.release }
func (r releaseStub) Digest(version string) ([sha256.Size]byte, error) {
	if update.CompareVersion(version, r.release.MinSafeVersion) < 0 {
		return [sha256.Size]byte{}, update.ErrPolicy
	}
	return sha256.Sum256([]byte(version)), nil
}
func (r releaseStub) Download(_ context.Context, version string, _ *update.Pin) ([]byte, error) {
	_, err := r.Digest(version)
	return []byte(version), err
}

func testCoordinator() (Coordinator, releaseStub, *trial, *time.Time) {
	now := time.Now().UTC()
	state := &trial{active: priorVersion, journal: Journal{Current: priorVersion}}
	return Coordinator{Host: state, Fence: state, Now: func() time.Time { return now }, AutoEnabled: true},
		releaseStub{update.Release{Version: nextVersion, MinSafeVersion: priorVersion, PublishedAt: now, CompatibleUntil: now.Add(72 * time.Hour)}},
		state, &now
}

func TestUPF10AutoDelay(t *testing.T) {
	for _, scenario := range []struct {
		name           string
		elapsed        time.Duration
		enabled, apply bool
	}{
		{"opted-out", 60 * time.Hour, false, false},
		{"before-delay", PublicationDelay - time.Nanosecond, true, false},
		{"at-delay", PublicationDelay, true, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run, releases, state, now := testCoordinator()
			*now = now.Add(scenario.elapsed)
			run.AutoEnabled = scenario.enabled
			if err := run.Apply(t.Context(), releases, true); err != nil {
				t.Fatal(err)
			}
			if (state.active == nextVersion) != scenario.apply || (len(state.events) == 2) != scenario.apply {
				t.Fatalf("unexpected automatic activation: %v %+v", state.active, state.events)
			}
		})
	}
}

func TestUPF11Transition(t *testing.T) {
	for _, scenario := range []struct {
		name, failure, floor, active, outcome string
		steps                                 []string
		locked                                bool
	}{
		{"successful", "", priorVersion, nextVersion, Succeeded, []string{"preflight", "backup", "expand", "activate", "health"}, false},
		{"backup-failed", "backup", priorVersion, priorVersion, Failed, []string{"preflight", "backup"}, false},
		{"partial-expand", "expand", priorVersion, priorVersion, Failed, []string{"preflight", "backup", "expand"}, true},
		{"health-failed", "health", priorVersion, priorVersion, RolledBack, []string{"preflight", "backup", "expand", "activate", "health", "activate", "health"}, false},
		{"rollback-below-minimum", "health", nextVersion, nextVersion, Failed, []string{"preflight", "backup", "expand", "activate", "health"}, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run, release, state, _ := testCoordinator()
			release.release.MinSafeVersion, state.failure = scenario.floor, scenario.failure
			err := run.Apply(t.Context(), release, false)
			if (scenario.failure == "") != (err == nil) || state.active != scenario.active || state.locked != scenario.locked ||
				!reflect.DeepEqual(state.steps, scenario.steps) || len(state.events) != 2 ||
				state.events[0].Action != Started || state.events[1].Action != scenario.outcome || state.events[0].ID != state.events[1].ID {
				t.Fatalf("unexpected transition %v: %+v", err, state)
			}
		})
	}
}

func TestUPF11CompatibilityRevert(t *testing.T) {
	run, release, state, now := testCoordinator()
	state.failure = "expand"
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) || !state.locked {
		t.Fatalf("partial expand = %v", err)
	}
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked retry = %v", err)
	}
	start := *now
	*now = release.release.CompatibleUntil
	if err := run.Revert(t.Context(), release); !errors.Is(err, ErrCompatibility) || !state.locked {
		t.Fatalf("outside compatibility interval = %v", err)
	}
	*now = start
	if err := run.Revert(t.Context(), release); err != nil || state.locked || state.active != priorVersion {
		t.Fatalf("approved revert = %v, %+v", err, state)
	}
	if err := run.Apply(t.Context(), release, false); err != nil {
		t.Fatal(err)
	}
	before := len(state.steps)
	if err := run.Apply(t.Context(), release, false); err != nil || before != len(state.steps) {
		t.Fatalf("duplicate activation = %v", err)
	}
}

func TestUPF11PreflightRejectionIsAuditedWithoutLock(t *testing.T) {
	run, release, state, _ := testCoordinator()
	state.failure = "preflight"
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) || state.locked ||
		len(state.events) != 1 || state.events[0].Action != Failed || state.events[0].Stage != "preflight" {
		t.Fatalf("preflight audit = %+v, error = %v", state.events, err)
	}
}
