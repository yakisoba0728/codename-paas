//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	priorVersion = "v1.0.0"
	nextVersion  = "v1.1.0"
	laterVersion = "v1.2.0"
)

var (
	errInjected = errors.New("injected failure")
	errCrash    = errors.New("process killed")
)

// trial is the host and fence double. It serializes the journal like
// SystemHost and enforces the compare-and-set of SetUpgradeFence.
type trial struct {
	steps    []string
	events   []Audit
	saved    []byte
	active   string
	staged   []byte
	expanded []byte
	// expandErr is what the staged candidate's executor reports.
	expandErr error
	failure   string
	broken    string
	locked    bool
	// crash kills the run right after the named point. It sees the last saved journal.
	crash func(point string, j Journal) bool
	// xacts is PostgreSQL's status of each fence transaction. A killed run's
	// open transaction aborts unless lingering keeps it in progress, as before
	// the server notices the closed connection.
	xacts     map[uint64]TransactionStatus
	lingering bool
}

func newTrial() *trial {
	state := &trial{active: priorVersion, xacts: map[uint64]TransactionStatus{}}
	if err := state.Save(Journal{Current: priorVersion}); err != nil {
		panic(err)
	}
	return state
}

func (t *trial) journal() Journal {
	var j Journal
	if err := json.Unmarshal(t.saved, &j); err != nil {
		panic(err)
	}
	return j
}

func (t *trial) die(point string) {
	if t.crash != nil && t.crash(point, t.journal()) {
		t.crash = nil
		panic(errCrash)
	}
}

func (t *trial) collect(event, version string) error {
	t.steps = append(t.steps, event)
	t.die(event)
	if event == t.failure || event+":"+version == t.broken {
		t.failure = ""
		return errInjected
	}
	return nil
}

func (t *trial) Step(_ context.Context, event, version string) error {
	return t.collect(event, version)
}
func (t *trial) Stage(binary []byte) error {
	if t.failure == "stage" {
		t.failure = ""
		return errInjected
	}
	t.staged = binary
	return nil
}
func (t *trial) Expand(_ context.Context, target Target) error {
	t.expanded = t.staged
	if t.expandErr != nil {
		t.steps = append(t.steps, "expand")
		return t.expandErr
	}
	return t.collect("expand", target.Version)
}
func (t *trial) ActiveDigest() ([sha256.Size]byte, error) {
	return sha256.Sum256([]byte(t.active)), nil
}
func (t *trial) Activate(binary []byte) error {
	t.active = string(binary)
	return t.collect("activate", t.active)
}
func (t *trial) Load() (Journal, error) { return t.journal(), nil }
func (t *trial) Save(j Journal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	t.saved = raw
	t.die("save")
	return nil
}
func (t *trial) Locked(context.Context) (bool, error) { return t.locked, nil }
func (t *trial) Begin(_ context.Context, audit Audit, resume bool, record func(uint64) error) error {
	if resume != t.locked {
		return ports.ErrUpgradeFence
	}
	return t.transact(record, audit, true, "begin")
}
func (t *trial) Finish(_ context.Context, audit Audit, locked bool, record func(uint64) error) error {
	if !t.locked {
		return ports.ErrUpgradeFence
	}
	return t.transact(record, audit, locked, "finish")
}

// transact commits a fence change after record, like SetUpgradeFence.
func (t *trial) transact(record func(uint64) error, audit Audit, locked bool, point string) error {
	xact := uint64(len(t.xacts) + 1)
	t.xacts[xact] = TransactionInProgress
	defer func() {
		if t.xacts[xact] == TransactionInProgress && !t.lingering {
			t.xacts[xact] = TransactionAborted
		}
	}()
	if err := record(xact); err != nil {
		return err
	}
	t.locked = locked
	t.events = append(t.events, audit)
	t.xacts[xact] = TransactionCommitted
	t.die(point)
	return nil
}
func (t *trial) Transaction(_ context.Context, xact uint64) (TransactionStatus, error) {
	if status, ok := t.xacts[xact]; ok {
		return status, nil
	}
	return TransactionAborted, nil
}
func (t *trial) Reject(_ context.Context, audit Audit) error {
	t.events = append(t.events, audit)
	return nil
}

func (t *trial) trail() []string { return trailOf(t.events) }

// trailOf renders audit events as action@stage with one number per attempt.
func trailOf(events []Audit) []string {
	ids := map[string]int{}
	var trail []string
	for _, event := range events {
		if _, ok := ids[event.ID.String()]; !ok {
			ids[event.ID.String()] = len(ids) + 1
		}
		action := map[string]string{Started: "started", Succeeded: "succeeded", RolledBack: "rolled_back", Failed: "failed"}[event.Action]
		trail = append(trail, fmt.Sprintf("#%d:%s@%s", ids[event.ID.String()], action, event.Stage))
	}
	return trail
}

type releaseStub struct {
	release update.Release
	digests map[string][sha256.Size]byte
	failure error
}

func (r releaseStub) Latest() update.Release { return r.release }
func (r releaseStub) Digest(version string) ([sha256.Size]byte, error) {
	if update.CompareVersion(version, r.release.MinSafeVersion) < 0 {
		return [sha256.Size]byte{}, update.ErrPolicy
	}
	if digest, ok := r.digests[version]; ok {
		return digest, nil
	}
	return sha256.Sum256([]byte(version)), nil
}
func (r releaseStub) Download(_ context.Context, version string, _ *update.Pin) ([]byte, error) {
	if r.failure != nil {
		return nil, r.failure
	}
	_, err := r.Digest(version)
	return []byte(version), err
}

func testCoordinator() (Coordinator, releaseStub, *trial, *time.Time) {
	now := time.Now().UTC()
	state := newTrial()
	return Coordinator{Host: state, Fence: state, Now: func() time.Time { return now }, AutoEnabled: true},
		releaseStub{release: update.Release{Version: nextVersion, MinSafeVersion: priorVersion, PublishedAt: now, CompatibleUntil: now.Add(72 * time.Hour)}},
		state, &now
}

// killed runs one coordinator call and reports whether the trial killed it.
func killed(run func() error) (err error, crashed bool) {
	defer func() {
		if r := recover(); r != nil {
			if err, ok := r.(error); !ok || !errors.Is(err, errCrash) {
				panic(r)
			}
			crashed = true
		}
	}()
	return run(), false
}

func digest(version string) [sha256.Size]byte { return sha256.Sum256([]byte(version)) }

func TestUPF10AutoDelay(t *testing.T) {
	for _, scenario := range []struct {
		name               string
		published, checked time.Duration // relative to the first sight
		enabled, apply     bool
	}{
		{"opted-out", 0, 60 * time.Hour, false, false},
		{"before-delay", 0, PublicationDelay - time.Nanosecond, true, false},
		{"at-delay", 0, PublicationDelay, true, true},
		{"backdated-publication", -PublicationDelay - time.Minute, PublicationDelay - time.Nanosecond, true, false},
		{"publication-after-first-sight", time.Hour, PublicationDelay, true, false},
		{"publication-after-first-sight-due", time.Hour, PublicationDelay + time.Hour, true, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run, release, state, now := testCoordinator()
			run.AutoEnabled = scenario.enabled
			release.release.PublishedAt = now.Add(scenario.published)
			if err := run.Apply(t.Context(), release, true); err != nil || state.active != priorVersion {
				t.Fatalf("first sight: %v %s", err, state.active)
			}
			*now = now.Add(scenario.checked)
			if err := run.Apply(t.Context(), release, true); err != nil {
				t.Fatal(err)
			}
			if (state.active == nextVersion) != scenario.apply || (len(state.events) == 2) != scenario.apply {
				t.Fatalf("unexpected automatic activation: %v %+v", state.active, state.events)
			}
		})
	}
}

// R6DV-003: the signed publication time alone cannot start the delay.
func TestUPF10AutoFirstSightOfBackdatedRelease(t *testing.T) {
	run, release, state, now := testCoordinator()
	*now = now.Add(PublicationDelay + time.Minute)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != priorVersion || len(state.events) != 0 {
		t.Fatalf("first observation of a backdated release: %v %s %+v", err, state.active, state.events)
	}
	seen := state.journal().Seen
	if seen.Target != (Target{nextVersion, digest(nextVersion)}) || !seen.First.Equal(*now) {
		t.Fatalf("first sight was not recorded: %+v", seen)
	}
	*now = now.Add(PublicationDelay - time.Nanosecond)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != priorVersion {
		t.Fatalf("applied before 48h of local observation: %v %s", err, state.active)
	}
	*now = now.Add(time.Nanosecond)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != nextVersion {
		t.Fatalf("not applied after 48h of local observation: %v %s", err, state.active)
	}
}

func TestUPF10AutoRestartsDelayForAnotherBinary(t *testing.T) {
	run, release, state, now := testCoordinator()
	start := *now
	if err := run.Apply(t.Context(), release, true); err != nil {
		t.Fatal(err)
	}
	*now = start.Add(time.Hour)
	release.digests = map[string][sha256.Size]byte{nextVersion: sha256.Sum256([]byte("re-signed"))}
	if err := run.Apply(t.Context(), release, true); err != nil {
		t.Fatal(err)
	}
	*now = start.Add(PublicationDelay)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != priorVersion || !state.journal().Seen.First.Equal(start.Add(time.Hour)) {
		t.Fatalf("a different binary inherited the first sight: %v %s %+v", err, state.active, state.journal().Seen)
	}
}

func TestUPF10AutoStopsWhenClockRunsBack(t *testing.T) {
	run, release, state, now := testCoordinator()
	start := *now
	current := release
	current.release.Version = priorVersion
	if err := run.Apply(t.Context(), current, true); err != nil || !state.journal().Seen.Last.Equal(start) {
		t.Fatalf("observation of an up-to-date installation: %v %+v", err, state.journal().Seen)
	}
	*now = start.Add(-PublicationDelay)
	if err := run.Apply(t.Context(), release, true); !errors.Is(err, ErrClock) || state.journal().Seen.Version != "" {
		t.Fatalf("first sight under a clock that ran back: %v %+v", err, state.journal().Seen)
	}
	if err := run.Apply(t.Context(), release, false); err != nil || state.active != nextVersion {
		t.Fatalf("operator upgrade under a clock that ran back: %v %s", err, state.active)
	}
}

func TestUPF10AutoRetriesRolledBackCandidate(t *testing.T) {
	run, release, state, now := testCoordinator()
	state.broken = "health:" + nextVersion
	if err := run.Apply(t.Context(), release, true); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(PublicationDelay)
	for tick := range 3 {
		err := run.Apply(t.Context(), release, true)
		if (tick == 0) != errors.Is(err, errInjected) || (tick > 0 && err != nil) {
			t.Fatalf("tick %d: %v", tick, err)
		}
	}
	if count(state.steps, "backup") != 1 || state.active != priorVersion || state.locked ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:rolled_back@health"}) {
		t.Fatalf("a rolled-back candidate was retried automatically: %v %v", state.steps, state.trail())
	}
	if held := state.journal().Held; held != (Target{nextVersion, digest(nextVersion)}) {
		t.Fatalf("rolled-back candidate was not held: %+v", held)
	}
	release.release.Version = laterVersion
	*now = now.Add(time.Hour)
	if err := run.Apply(t.Context(), release, true); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(PublicationDelay)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != laterVersion {
		t.Fatalf("a newer release stayed held: %v %s", err, state.active)
	}
}

func TestUPF10AutoUndoesOperatorRevert(t *testing.T) {
	run, release, state, now := testCoordinator()
	if err := run.Apply(t.Context(), release, true); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(PublicationDelay)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != nextVersion {
		t.Fatalf("auto apply: %v %s", err, state.active)
	}
	if err := run.Revert(t.Context(), release); err != nil || state.active != priorVersion {
		t.Fatalf("revert: %v %s", err, state.active)
	}
	*now = now.Add(time.Hour)
	if err := run.Apply(t.Context(), release, true); err != nil || state.active != priorVersion {
		t.Fatalf("--auto re-applied %s right after the operator reverted it: %v", nextVersion, err)
	}
	if err := run.Apply(t.Context(), release, false); err != nil || state.active != nextVersion || state.journal().Held != (Target{}) {
		t.Fatalf("operator upgrade of a held release: %v %s %+v", err, state.active, state.journal().Held)
	}
}

func TestUPF11Transition(t *testing.T) {
	for _, scenario := range []struct {
		name, failure, floor, active, outcome string
		steps                                 []string
		locked                                bool
		journal                               Journal
	}{
		{"successful", "", priorVersion, nextVersion, Succeeded, []string{"preflight", "backup", "expand", "activate", "health"}, false,
			Journal{Current: nextVersion, Prior: Target{priorVersion, digest(priorVersion)}}},
		{"backup-failed", "backup", priorVersion, priorVersion, Failed, []string{"preflight", "backup"}, false,
			Journal{Current: priorVersion}},
		{"partial-expand", "expand", priorVersion, priorVersion, Failed, []string{"preflight", "backup", "expand"}, true,
			Journal{Current: priorVersion, Prior: Target{priorVersion, digest(priorVersion)}, Held: Target{nextVersion, digest(nextVersion)}}},
		{"health-failed", "health", priorVersion, priorVersion, RolledBack, []string{"preflight", "backup", "expand", "activate", "health", "activate", "health"}, false,
			Journal{Current: priorVersion, Held: Target{nextVersion, digest(nextVersion)}}},
		{"rollback-below-minimum", "health", nextVersion, nextVersion, Failed, []string{"preflight", "backup", "expand", "activate", "health"}, true,
			Journal{Current: priorVersion, Prior: Target{priorVersion, digest(priorVersion)}, Held: Target{nextVersion, digest(nextVersion)}}},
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
			got := state.journal()
			if scenario.journal.Prior.Version != "" {
				scenario.journal.CompatibleUntil = release.release.CompatibleUntil
			}
			if !reflect.DeepEqual(got, scenario.journal) {
				t.Fatalf("settled journal\n got %+v\nwant %+v", got, scenario.journal)
			}
			if count(state.steps, "expand") > 0 && string(state.expanded) != nextVersion {
				t.Fatalf("expand ran outside the verified candidate: %q", state.expanded)
			}
		})
	}
}

// R6DV-008 and R6DRO-003: a candidate that no longer matches its digest and a
// busy executor ran no DDL, so they close the attempt and release the hold.
func TestUPF11ExpandWithoutDDL(t *testing.T) {
	for _, scenario := range []struct {
		err   error
		stage string
	}{{ErrCandidate, "verification"}, {ports.ErrMigrationBusy, "expand"}} {
		run, release, state, _ := testCoordinator()
		state.expandErr = scenario.err
		err := run.Apply(t.Context(), release, false)
		if !errors.Is(err, scenario.err) || state.locked || state.active != priorVersion || state.journal().Attempt != (Attempt{}) ||
			!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@" + scenario.stage}) {
			t.Fatalf("%v: %v %+v", scenario.err, err, state)
		}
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
	for _, failure := range []string{"preflight", "stage"} {
		run, release, state, _ := testCoordinator()
		state.failure = failure
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) || state.locked || state.journal().Attempt != (Attempt{}) ||
			len(state.events) != 1 || state.events[0].Action != Failed || state.events[0].Stage != "preflight" {
			t.Fatalf("%s audit = %+v, error = %v", failure, state.events, err)
		}
	}
}

func TestUPF11ApplyGuards(t *testing.T) {
	t.Run("locked-installation", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		state.locked = true
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) || len(state.steps) != 0 || len(state.events) != 0 {
			t.Fatalf("upgrade of a locked installation: %v %v", err, state.steps)
		}
	})
	t.Run("downgrade", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		release.release.Version, release.release.MinSafeVersion = "v0.9.0", "v0.9.0"
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, update.ErrPolicy) || len(state.steps) != 0 {
			t.Fatalf("downgrade: %v %v", err, state.steps)
		}
	})
	t.Run("same-version-other-binary", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		release.release.Version = priorVersion
		state.active = "replaced"
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, update.ErrPolicy) {
			t.Fatalf("active binary differs from the signed current release: %v", err)
		}
	})
	t.Run("revert-binds-prior-digest", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		if err := run.Apply(t.Context(), release, false); err != nil {
			t.Fatal(err)
		}
		release.digests = map[string][sha256.Size]byte{priorVersion: sha256.Sum256([]byte("re-signed"))}
		if err := run.Revert(t.Context(), release); !errors.Is(err, update.ErrPolicy) || state.active != nextVersion {
			t.Fatalf("revert to a binary other than the one replaced: %v %s", err, state.active)
		}
	})
	t.Run("revert-window-rechecked-after-download", func(t *testing.T) {
		run, release, state, now := testCoordinator()
		if err := run.Apply(t.Context(), release, false); err != nil {
			t.Fatal(err)
		}
		view := windowView{releaseStub: release, now: now, until: release.release.CompatibleUntil}
		if err := run.Revert(t.Context(), view); !errors.Is(err, ErrCompatibility) || state.active != nextVersion {
			t.Fatalf("revert after the window closed during download: %v %s", err, state.active)
		}
	})
}

// C06 (R6DRO-007): a closed window refuses a revert before any download, and
// the refusal names the window even when the prior release is no longer safe.
func TestUPF11RevertWindowClosed(t *testing.T) {
	run, release, state, now := testCoordinator()
	if err := run.Apply(t.Context(), release, false); err != nil {
		t.Fatal(err)
	}
	*now = release.release.CompatibleUntil
	view := countingView{releaseStub: release, downloads: new(int)}
	if err := run.Revert(t.Context(), view); !errors.Is(err, ErrCompatibility) || *view.downloads != 0 {
		t.Fatalf("revert after the window closed: %v (downloads %d)", err, *view.downloads)
	}
	view.release.MinSafeVersion = nextVersion
	if err := run.Revert(t.Context(), view); !errors.Is(err, ErrCompatibility) || *view.downloads != 0 || state.active != nextVersion {
		t.Fatalf("revert below the new minimum after the window closed: %v (downloads %d) %s", err, *view.downloads, state.active)
	}
}

// countingView counts the binaries a coordinator downloads.
type countingView struct {
	releaseStub
	downloads *int
}

func (v countingView) Download(ctx context.Context, version string, pin *update.Pin) ([]byte, error) {
	*v.downloads++
	return v.releaseStub.Download(ctx, version, pin)
}

// windowView closes the compatibility window while the prior binary downloads.
type windowView struct {
	releaseStub
	now   *time.Time
	until time.Time
}

func (v windowView) Download(ctx context.Context, version string, pin *update.Pin) ([]byte, error) {
	*v.now = v.until
	return v.releaseStub.Download(ctx, version, pin)
}

func TestUPF11RejectionsFoldRepeats(t *testing.T) {
	run, release, state, _ := testCoordinator()
	state.broken = "preflight:" + nextVersion
	for range 3 {
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) {
			t.Fatal(err)
		}
	}
	opened := errors.New("expired metadata")
	for range 2 {
		if err := run.Reject(t.Context(), "", "verification", opened); !errors.Is(err, opened) {
			t.Fatal(err)
		}
	}
	offline := release
	offline.failure = fmt.Errorf("%w: connection refused", update.ErrUnavailable)
	if err := run.Apply(t.Context(), offline, false); !errors.Is(err, update.ErrUnavailable) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(state.trail(), []string{"#1:failed@preflight", "#2:failed@verification"}) {
		t.Fatalf("repeated refusals were audited again: %v", state.trail())
	}
	current := release
	current.release.Version = priorVersion
	if err := run.Apply(t.Context(), current, false); err != nil || state.journal().Rejected != "" {
		t.Fatalf("clean run kept the folded refusal: %v %q", err, state.journal().Rejected)
	}
	if err := run.Reject(t.Context(), "", "verification", opened); !errors.Is(err, opened) || len(state.events) != 3 {
		t.Fatalf("refusal after a clean run was folded: %v", state.trail())
	}
}

// R6DV-004: every crash window is closed by the next run under the crashed
// attempt's identity, and only a crash after the schema may change keeps the lock.
func TestUPF11RecoversInterruptedAttempts(t *testing.T) {
	for _, scenario := range []interruption{
		{"after-attempt-saved", "", func(p string, j Journal) bool { return p == "save" && j.Attempt.Stage == stageBegin },
			false, nil, false, priorVersion, priorVersion, ErrInterrupted},
		{"after-fence-begin", "", func(p string, _ Journal) bool { return p == "begin" },
			false, []string{"#1:started@backup", "#1:failed@begin"}, false, priorVersion, priorVersion, ErrInterrupted},
		{"during-backup", "", func(p string, _ Journal) bool { return p == "backup" },
			true, []string{"#1:started@backup", "#1:failed@backup"}, false, priorVersion, priorVersion, ErrInterrupted},
		{"during-expand", "", func(p string, _ Journal) bool { return p == "expand" },
			false, []string{"#1:started@backup", "#1:failed@expand"}, true, priorVersion, priorVersion, ErrLocked},
		{"after-activate", "", func(p string, j Journal) bool { return p == "activate" && j.Attempt.Stage == stageActivate },
			false, []string{"#1:started@backup", "#1:rolled_back@activate"}, false, priorVersion, priorVersion, ErrInterrupted},
		{"during-health", "", func(p string, j Journal) bool { return p == "health" && j.Attempt.Stage == stageActivate },
			false, []string{"#1:started@backup", "#1:rolled_back@activate"}, false, priorVersion, priorVersion, ErrInterrupted},
		{"health-after-window", "", func(p string, j Journal) bool { return p == "health" && j.Attempt.Stage == stageActivate },
			true, []string{"#1:started@backup", "#1:failed@activate"}, true, nextVersion, priorVersion, ErrCompatibility},
		{"during-rollback", "health", func(p string, j Journal) bool { return p == "activate" && j.Attempt.Stage == stageRollback },
			false, []string{"#1:started@backup", "#1:rolled_back@rollback"}, false, priorVersion, priorVersion, ErrInterrupted},
		{"outcome-before-fence", "", func(p string, j Journal) bool { return p == "save" && j.Attempt.Outcome.Action == Succeeded },
			false, []string{"#1:started@backup", "#1:succeeded@health"}, false, nextVersion, nextVersion, ErrInterrupted},
		{"after-fence-finish", "", func(p string, _ Journal) bool { return p == "finish" },
			true, []string{"#1:started@backup", "#1:succeeded@health"}, false, nextVersion, nextVersion, ErrInterrupted},
	} {
		t.Run(scenario.name, scenario.check)
	}
}

// interruption crashes an Apply where crash matches; late moves the clock past
// the compatibility window before the next run recovers.
type interruption struct {
	name      string
	failure   string
	crash     func(string, Journal) bool
	late      bool
	trail     []string
	locked    bool
	active    string
	current   string
	recovered error
}

func (scenario interruption) check(t *testing.T) {
	run, release, state, now := testCoordinator()
	state.failure, state.crash = scenario.failure, scenario.crash
	if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	if scenario.late {
		*now = release.release.CompatibleUntil
	}
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, scenario.recovered) {
		t.Fatalf("recovery: %v", err)
	}
	if j := state.journal(); j.Attempt.ID != (work.ID{}) || j.Current != scenario.current ||
		!reflect.DeepEqual(state.trail(), scenario.trail) || state.locked != scenario.locked || state.active != scenario.active {
		t.Fatalf("after recovery: %v locked=%v active=%s journal=%+v", state.trail(), state.locked, state.active, j)
	}
	if count(state.steps, "backup") > 1 || count(state.steps, "expand") > 1 {
		t.Fatalf("recovery repeated a schema step: %v", state.steps)
	}
	events := len(state.events)
	if err := run.Apply(t.Context(), release, false); errors.Is(err, ErrInterrupted) || len(state.events) < events {
		t.Fatalf("recovery was not settled: %v", err)
	}
}

// R6DV-004: a crash after the fence committed the success leaves only the journal behind.
func TestUPF11CrashBetweenFinishAndJournal(t *testing.T) {
	run, release, state, now := testCoordinator()
	state.crash = func(p string, _ Journal) bool { return p == "finish" }
	if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	if j := state.journal(); state.locked || j.Attempt.Outcome.Action != Succeeded || state.active != nextVersion {
		t.Fatalf("unexpected crash state: %+v %+v", state, j)
	}
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrInterrupted) || errors.Is(err, ErrLocked) {
		t.Fatalf("apply after crash: %v", err)
	}
	*now = release.release.CompatibleUntil
	if err := run.Apply(t.Context(), release, false); err != nil || len(state.events) != 2 || state.journal().Current != nextVersion {
		t.Fatalf("after the compatibility window: %v %v %+v", err, state.trail(), state.journal())
	}
}

// R6DV-004: a crash between the attempt record and the fence commit leaves neither lock nor audit.
func TestUPF11CrashBeforeFence(t *testing.T) {
	run, release, state, _ := testCoordinator()
	state.crash = func(p string, j Journal) bool { return p == "save" && j.Attempt.Stage == stageBegin }
	if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrInterrupted) || state.locked || len(state.events) != 0 {
		t.Fatalf("closing an attempt that never reached the fence: %v %v", err, state.trail())
	}
	if err := run.Apply(t.Context(), release, false); err != nil || state.active != nextVersion ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:succeeded@health"}) {
		t.Fatalf("upgrade after recovery: %v %v", err, state.trail())
	}
}

// R6DV-004: a crash before any schema change unlocks even after the window closed.
func TestUPF11CrashDuringBackup(t *testing.T) {
	run, release, state, now := testCoordinator()
	state.crash = func(p string, _ Journal) bool { return p == "backup" }
	if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed || !state.locked {
		t.Fatalf("the crash point was not reached: locked=%v", state.locked)
	}
	*now = release.release.CompatibleUntil
	if err := run.Revert(t.Context(), release); !errors.Is(err, ErrInterrupted) || state.locked || state.active != priorVersion ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@backup"}) {
		t.Fatalf("revert after the window: %v locked=%v %v", err, state.locked, state.trail())
	}
}

// UP-F-07: neither the operator nor --auto applies a recalled release, while
// an installed recalled release stays and --revert keeps working.
func TestUPF07RecalledReleaseIsNotApplied(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		run, release, state, _ := testCoordinator()
		release.release.Recalled, release.release.RecallReason = true, "expand loses data"
		for range 2 {
			if err := run.Apply(t.Context(), release, automatic); !errors.Is(err, update.ErrRecalled) || state.locked || len(state.steps) != 0 {
				t.Fatalf("auto=%v: recalled release: %v %v", automatic, err, state.steps)
			}
		}
		if !reflect.DeepEqual(state.trail(), []string{"#1:failed@verification"}) || state.journal().Seen.Target != (Target{}) {
			t.Fatalf("auto=%v: recall refusal: %v %+v", automatic, state.trail(), state.journal().Seen)
		}
	}
	run, release, state, _ := testCoordinator()
	if err := run.Apply(t.Context(), release, false); err != nil {
		t.Fatal(err)
	}
	release.release.Recalled = true
	if err := run.Apply(t.Context(), release, false); err != nil || state.active != nextVersion {
		t.Fatalf("installed recalled release: %v active=%s", err, state.active)
	}
	if err := run.Revert(t.Context(), release); err != nil || state.active != priorVersion {
		t.Fatalf("revert from a recalled release: %v active=%s", err, state.active)
	}
}

// R6DRO-004: a Begin that the fence refused committed nothing, so no later
// run may close that attempt with a terminal event.
func TestUPF11RefusedBeginLeavesNoAttempt(t *testing.T) {
	run, release, state, _ := testCoordinator()
	fence := fileFence{path: filepath.Join(privateDir(t), "fence.json")}
	run.Fence = DatabaseFence{Store: fence, Installation: fixtureInstallation}
	state.failure = "expand"
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) {
		t.Fatalf("partial expand: %v", err)
	}
	record, err := fence.load()
	if err != nil || !record.Locked {
		t.Fatalf("hold: %+v %v", record, err)
	}
	record.Restoring = true
	if err := fence.store(record); err != nil {
		t.Fatal(err)
	}
	if err := run.Revert(t.Context(), release); !errors.Is(err, ports.ErrUpgradeFence) || state.journal().Attempt != (Attempt{}) {
		t.Fatalf("revert under a restore lock: %v %+v", err, state.journal().Attempt)
	}
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) || errors.Is(err, ErrInterrupted) {
		t.Fatalf("run after the refusal: %v", err)
	}
	record, err = fence.load()
	if err != nil {
		t.Fatal(err)
	}
	requireStarts(t, record.Events)
}

// requireStarts checks that every terminal event closes a started attempt.
func requireStarts(t *testing.T, events []Audit) {
	t.Helper()
	started := map[work.ID]bool{}
	for _, event := range events {
		if event.Action == Started {
			started[event.ID] = true
		} else if !started[event.ID] {
			t.Errorf("terminal %s@%s without a start: %v", event.Action, event.Stage, trailOf(events))
		}
	}
}

// R6DRO-002: a run that cannot open the repository still closes an attempt
// that needs no earlier binary. Only a binary stage waits for the repository.
func TestUPF11UnreachableRepositoryClosesInterruptedAttempt(t *testing.T) {
	outage := errors.Join(update.ErrUnavailable, errInjected)
	t.Run("backup", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		state.crash = func(p string, _ Journal) bool { return p == "backup" }
		if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
			t.Fatal("the crash point was not reached")
		}
		if err := run.Reject(t.Context(), "", "verification", outage); !errors.Is(err, ErrInterrupted) || !errors.Is(err, update.ErrUnavailable) ||
			state.locked || !reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@backup"}) {
			t.Fatalf("closing without the repository: %v locked=%v %v", err, state.locked, state.trail())
		}
	})
	t.Run("activate", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		state.crash = func(p string, _ Journal) bool { return p == "activate" }
		if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
			t.Fatal("the crash point was not reached")
		}
		if err := run.Reject(t.Context(), "", "verification", outage); !errors.Is(err, ErrRepository) || !state.locked ||
			state.journal().Attempt.Stage != stageActivate || len(state.events) != 1 {
			t.Fatalf("binary stage without the repository: %v locked=%v %v", err, state.locked, state.trail())
		}
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrInterrupted) || state.locked || state.active != priorVersion {
			t.Fatalf("closing with the repository: %v locked=%v active=%s", err, state.locked, state.active)
		}
	})
}

func TestUPF11RecoversInterruptedRevert(t *testing.T) {
	t.Run("after-activate", revertCrashAfterActivate)
	t.Run("resumed-from-lock", revertCrashResumedFromLock)
}

func revertCrashAfterActivate(t *testing.T) {
	run, release, state, _ := testCoordinator()
	if err := run.Apply(t.Context(), release, false); err != nil {
		t.Fatal(err)
	}
	state.crash = func(p string, j Journal) bool { return p == "activate" && j.Attempt.Revert }
	if _, crashed := killed(func() error { return run.Revert(t.Context(), release) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	if err := run.Revert(t.Context(), release); !errors.Is(err, ErrInterrupted) || state.locked || state.active != priorVersion ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:succeeded@health", "#2:started@revert", "#2:rolled_back@revert"}) {
		t.Fatalf("revert recovery: %v %v", err, state.trail())
	}
	if j := state.journal(); j.Current != priorVersion || j.Held != (Target{nextVersion, digest(nextVersion)}) || j.Prior != (Target{}) {
		t.Fatalf("journal after revert recovery: %+v", j)
	}
}

func revertCrashResumedFromLock(t *testing.T) {
	run, release, state, _ := testCoordinator()
	state.failure = "expand"
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	state.crash = func(p string, j Journal) bool {
		return p == "save" && j.Attempt.Revert && j.Attempt.Stage == stageBegin
	}
	if _, crashed := killed(func() error { return run.Revert(t.Context(), release) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	if err := run.Revert(t.Context(), release); !errors.Is(err, ErrInterrupted) || errors.Is(err, ErrLocked) || !state.locked {
		t.Fatalf("closing a resumed revert: %v", err)
	}
	if err := run.Revert(t.Context(), release); err != nil || state.locked ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@expand", "#2:started@revert", "#2:rolled_back@revert"}) {
		t.Fatalf("revert after recovery: %v %v", err, state.trail())
	}
	requireTerminalOnce(t, state.events)
}

func count(steps []string, name string) int {
	n := 0
	for _, step := range steps {
		if step == name {
			n++
		}
	}
	return n
}

// requireTerminalOnce checks the attempt audit of 02 A.10 and UP-INV-05·06
// (R6DRO-001·004): every terminal event follows its attempt's start, and an
// attempt has at most one terminal event.
func requireTerminalOnce(t *testing.T, events []Audit) {
	t.Helper()
	started, terminals := map[work.ID]bool{}, map[work.ID]int{}
	for _, event := range events {
		if event.Action == Started {
			started[event.ID] = true
			continue
		}
		if terminals[event.ID]++; !started[event.ID] || terminals[event.ID] > 1 {
			t.Fatalf("attempt audit %v", trailOf(events))
		}
	}
}

// R6DRO-001: the next run asks PostgreSQL whether the recorded terminal
// transaction of a lock-keeping attempt committed. A committed one is only
// settled, a rolled-back one is committed again, an open one ends the run
// (the timer skips it), and a forgotten one is settled without a commit.
func TestUPF11TerminalTransaction(t *testing.T) {
	beforeCommit := func(p string, j Journal) bool { return p == "save" && j.Attempt.FinishXact != 0 }
	afterCommit := func(p string, _ Journal) bool { return p == "finish" }
	once := []string{"#1:started@backup", "#1:failed@expand"}
	for _, scenario := range []struct {
		name              string
		crash             func(string, Journal) bool
		lingering, forget bool
		recovered         error
		trail             []string
	}{
		{"rolled-back", beforeCommit, false, false, ErrLocked, once},
		{"committed", afterCommit, false, false, ErrLocked, once},
		{"in-progress", beforeCommit, true, false, ErrLocked, once},
		{"forgotten-after-commit", afterCommit, false, true, ErrForgotten, once},
		{"forgotten-before-commit", beforeCommit, false, true, ErrForgotten, once[:1]},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run, release, state, _ := testCoordinator()
			state.failure, state.crash, state.lingering = "expand", scenario.crash, scenario.lingering
			if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
				t.Fatal("the crash point was not reached")
			}
			xact := state.journal().Attempt.FinishXact
			if scenario.forget {
				state.xacts[xact] = TransactionForgotten
			}
			if scenario.lingering {
				requireRunsWait(t, run, release, state)
				state.xacts[xact] = TransactionAborted
			}
			if err := run.Apply(t.Context(), release, false); !errors.Is(err, scenario.recovered) || !state.locked ||
				!reflect.DeepEqual(state.trail(), scenario.trail) || state.journal().Attempt != (Attempt{}) {
				t.Fatalf("recovery: %v %v", err, state.trail())
			}
			if err := run.Revert(t.Context(), release); err != nil || state.locked {
				t.Fatalf("revert after recovery: %v", err)
			}
			requireTerminalOnce(t, state.events)
		})
	}
}

// R6DRO-001: an interrupted start whose transaction PostgreSQL no longer
// knows is dropped without a terminal event, and the run names it.
func TestUPF11ForgottenStart(t *testing.T) {
	run, release, state, _ := testCoordinator()
	state.crash = func(p string, j Journal) bool { return p == "save" && j.Attempt.BeginXact != 0 }
	if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	state.xacts[state.journal().Attempt.BeginXact] = TransactionForgotten
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrInterrupted) || !errors.Is(err, ErrForgotten) ||
		state.journal().Attempt != (Attempt{}) || len(state.events) != 0 {
		t.Fatalf("forgotten start: %v %v", err, state.trail())
	}
}

// requireRunsWait checks that an open fence transaction ends a manual run and
// that the timer skips the round without an audit.
func requireRunsWait(t *testing.T, run Coordinator, release releaseStub, state *trial) {
	t.Helper()
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrInProgress) {
		t.Fatalf("manual run over an open fence transaction: %v", err)
	}
	if err := run.Apply(t.Context(), release, true); err != nil || len(state.events) != 1 {
		t.Fatalf("timer run over an open fence transaction: %v %v", err, state.trail())
	}
}

// settleFails fails the journal write that settles a closed attempt, like a full disk.
type settleFails struct {
	*trial
	failures int
}

func (h *settleFails) Save(j Journal) error {
	if j.Attempt == (Attempt{}) && h.failures > 0 {
		h.failures--
		return errInjected
	}
	return h.trial.Save(j)
}

// R6DRO-001: a lock-keeping terminal event stays single when the run dies
// after its commit and when the recovering run dies too.
func TestUPF11LockedTerminalOnce(t *testing.T) {
	t.Run("rollback-below-minimum", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		release.release.MinSafeVersion = nextVersion
		state.failure = "health"
		state.crash = func(p string, j Journal) bool { return p == "finish" && j.Attempt.Outcome.Lock }
		if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
			t.Fatal("the crash point was not reached")
		}
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) ||
			!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@health"}) {
			t.Fatalf("recovery: %v %v", err, state.trail())
		}
	})
	t.Run("recovery-dies-after-commit", func(t *testing.T) {
		run, release, state, _ := testCoordinator()
		state.crash = func(p string, _ Journal) bool { return p == "expand" }
		if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
			t.Fatal("the crash point was not reached")
		}
		state.crash = func(p string, _ Journal) bool { return p == "finish" }
		if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
			t.Fatal("the recovery crash point was not reached")
		}
		if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) ||
			!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@expand"}) {
			t.Fatalf("second recovery: %v %v", err, state.trail())
		}
	})
}

// R6DRO-001: a lock-keeping terminal event stays single while settling the
// journal keeps failing.
func TestUPF11SettleKeepsFailing(t *testing.T) {
	run, release, state, _ := testCoordinator()
	host := &settleFails{trial: state}
	run.Host = host
	state.failure = "expand"
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) {
		t.Fatalf("partial expand: %v", err)
	}
	host.failures, state.broken = 3, "activate:"+priorVersion
	for range 3 {
		if err := run.Revert(t.Context(), release); !errors.Is(err, errInjected) {
			t.Fatalf("revert while settling fails: %v", err)
		}
	}
	if err := run.Revert(t.Context(), release); !errors.Is(err, ErrLocked) ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@expand", "#2:started@revert", "#2:failed@revert"}) {
		t.Fatalf("revert after settling: %v %v", err, state.trail())
	}
	requireTerminalOnce(t, state.events)
}

// R6DRO-004: a resumed revert that the restore lock refuses leaves no
// attempt behind, so no terminal event without a start follows.
func TestUPF11RefusedResumeLeavesNoAttempt(t *testing.T) {
	run, release, state, _ := testCoordinator()
	fence := fileFence{path: filepath.Join(privateDir(t), "fence.json")}
	run.Fence = DatabaseFence{Store: fence, Installation: fixtureInstallation}
	state.failure = "expand"
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, errInjected) {
		t.Fatalf("partial expand: %v", err)
	}
	record, err := fence.load()
	if err != nil || !record.Locked {
		t.Fatalf("hold: %+v %v", record, err)
	}
	record.Restoring = true
	if err := fence.store(record); err != nil {
		t.Fatal(err)
	}
	if err := run.Revert(t.Context(), release); !errors.Is(err, ports.ErrUpgradeFence) || state.journal().Attempt != (Attempt{}) {
		t.Fatalf("revert under a restore lock: %v %+v", err, state.journal().Attempt)
	}
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) {
		t.Fatalf("run after the refusal: %v", err)
	}
	if record, err = fence.load(); err != nil || len(record.Events) != 2 {
		t.Fatalf("fence events: %v %v", trailOf(record.Events), err)
	}
	requireTerminalOnce(t, record.Events)
}

// FV-R6D-001: an operator releases the hold outside the tool while a partial
// expand's terminal event is pending. Every run reports the mismatch with the
// supported ways out and changes nothing: no audit, no hold, the same journal.
// With the hold back, the next run closes the attempt once and --revert
// releases the failed lock.
func TestUPF11FenceChangedOutsideTheTool(t *testing.T) {
	run, release, state, _ := testCoordinator()
	state.failure = "expand"
	state.crash = func(p string, j Journal) bool { return p == "save" && j.Attempt.FinishXact != 0 }
	if _, crashed := killed(func() error { return run.Apply(t.Context(), release, false) }); !crashed {
		t.Fatal("the crash point was not reached")
	}
	pending := state.saved
	state.locked = false
	for _, call := range []struct {
		name string
		run  func() error
	}{
		{"manual", func() error { return run.Apply(t.Context(), release, false) }},
		{"timer", func() error { return run.Apply(t.Context(), release, true) }},
		{"revert", func() error { return run.Revert(t.Context(), release) }},
		{"rejection", func() error { return run.Reject(t.Context(), nextVersion, "verification", errInjected) }},
	} {
		err := call.run()
		if !errors.Is(err, ErrFenceMismatch) || !errors.Is(err, ports.ErrUpgradeFence) || state.locked ||
			string(state.saved) != string(pending) || !reflect.DeepEqual(state.trail(), []string{"#1:started@backup"}) {
			t.Fatalf("%s run while the hold differs: %v %v", call.name, err, state.trail())
		}
	}
	state.locked = true
	if err := run.Apply(t.Context(), release, false); !errors.Is(err, ErrLocked) || !state.locked ||
		!reflect.DeepEqual(state.trail(), []string{"#1:started@backup", "#1:failed@expand"}) {
		t.Fatalf("run after the hold is back: %v %v", err, state.trail())
	}
	if err := run.Revert(t.Context(), release); err != nil || state.locked {
		t.Fatalf("revert: %v", err)
	}
	requireTerminalOnce(t, state.events)
}
