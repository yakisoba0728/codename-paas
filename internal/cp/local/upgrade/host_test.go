//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// The test binary doubles as the approved hook, the systemctl and cosign
// stand-ins and a coordinator process that is killed with SIGKILL at a chosen point.
const driverArg = "--upgrade-driver"

var fixtureInstallation = work.ID{0x01}

func TestMain(m *testing.M) {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	root := filepath.Dir(filepath.Dir(exe))
	switch filepath.Base(exe) {
	case "hook":
		os.Exit(fakeHook(root, os.Args[1:]))
	case "cosign":
		os.Exit(fakeCosign(root, os.Args[1:]))
	case "systemctl":
		if !slices.Equal(os.Args[1:], serverUnits) {
			os.Exit(2)
		}
		os.Exit(appendLine(root, "restart.log", "restart"))
	}
	if len(os.Args) == 6 && os.Args[1] == driverArg {
		os.Exit(drive(os.Args[2], os.Args[3], os.Args[4], os.Args[5]))
	}
	os.Exit(m.Run())
}

func appendLine(dir, name, line string) int {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 3
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 3
	}
	defer func() { _ = file.Close() }()
	if _, err := fmt.Fprintln(file, line); err != nil {
		return 3
	}
	return 0
}

// fakeHook records its argv and whether the API would see the run as live,
// checks the staged candidate and follows the kill and fail instructions that
// the test leaves in the fixture root.
func fakeHook(root string, args []string) int {
	live := "none"
	if ReadProgress(filepath.Join(root, "run", "attempt.json"), time.Now()) {
		live = "live"
	}
	if appendLine(root, "hook.log", strings.Join(args, " ")) != 0 || appendLine(root, "progress.log", args[0]+" "+live) != 0 {
		return 3
	}
	if len(args) == 4 {
		info, err := os.Stat(args[2])
		raw, readErr := os.ReadFile(args[2])
		sum := sha256.Sum256(raw)
		if err != nil || readErr != nil || info.Mode().Perm() != 0o500 || hex.EncodeToString(sum[:]) != args[3] {
			return 4
		}
	}
	step := strings.Join(args[:2], " ")
	if kill, _ := readIn(root, "kill"); string(kill) == step {
		_ = syscall.Kill(os.Getppid(), syscall.SIGKILL)
		time.Sleep(100 * time.Millisecond)
	}
	if fail, _ := readIn(root, "fail"); string(fail) == step {
		return 1
	}
	return 0
}

// readIn reads name without leaving dir.
func readIn(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(name)
}

func die(kill, point string) {
	if kill == point {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}
}

type fenceRecord struct {
	Locked, Restoring bool
	Installations     []work.ID
	Events            []Audit
}

// fileFence keeps the SetUpgradeFence contract in a file: the hold changes
// only from the expected value, and a beginning attempt also needs the
// installation to be free of restore and history locks.
type fileFence struct{ path, kill string }

func (f fileFence) load() (fenceRecord, error) {
	var record fenceRecord
	raw, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	return record, json.Unmarshal(raw, &record)
}

func (f fileFence) store(record fenceRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return update.WriteFile(f.path, raw, 0o600)
}

func (f fileFence) UpgradeLocked(context.Context, work.ID) (bool, error) {
	record, err := f.load()
	return record.Locked, err
}

func (f fileFence) SetUpgradeFence(_ context.Context, installation, attempt work.ID, action, version, stage string, expected, next, beginning bool) error {
	record, err := f.load()
	if err != nil {
		return err
	}
	if record.Locked != expected || (beginning && record.Restoring) {
		return ports.ErrUpgradeFence
	}
	record.Locked = next
	record.Installations = append(record.Installations, installation)
	record.Events = append(record.Events, Audit{ID: attempt, Action: action, Version: version, Stage: stage})
	if err := f.store(record); err != nil {
		return err
	}
	if beginning {
		die(f.kill, "begin")
	} else {
		die(f.kill, "finish")
	}
	return nil
}

func (f fileFence) RecordUpgradeRejection(_ context.Context, installation, attempt work.ID, action, version, stage string) error {
	record, err := f.load()
	if err != nil {
		return err
	}
	record.Installations = append(record.Installations, installation)
	record.Events = append(record.Events, Audit{ID: attempt, Action: action, Version: version, Stage: stage})
	return f.store(record)
}

// killingHost kills the driver right after a journal write or an activation.
type killingHost struct {
	SystemHost
	kill string
}

func (h killingHost) Save(j Journal) error {
	if err := h.SystemHost.Save(j); err != nil {
		return err
	}
	switch {
	case j.Attempt.Outcome.Action != "":
		die(h.kill, "save:outcome")
	case j.Attempt.Stage == stageBegin:
		die(h.kill, "save:begin")
	}
	return nil
}

func (h killingHost) Activate(binary []byte) error {
	if err := h.SystemHost.Activate(binary); err != nil {
		return err
	}
	die(h.kill, "activate")
	return nil
}

type binaryView struct{ release update.Release }

func fixtureBinary(version string) []byte { return []byte("\x7fELF codename-server " + version) }

func (v binaryView) Latest() update.Release { return v.release }
func (v binaryView) Digest(version string) ([sha256.Size]byte, error) {
	if update.CompareVersion(version, v.release.MinSafeVersion) < 0 {
		return [sha256.Size]byte{}, update.ErrPolicy
	}
	return sha256.Sum256(fixtureBinary(version)), nil
}
func (v binaryView) Download(_ context.Context, version string, _ *update.Pin) ([]byte, error) {
	_, err := v.Digest(version)
	return fixtureBinary(version), err
}

func fixtureHost(dir string) SystemHost {
	cfg := Config{InstalledVersion: priorVersion, Hook: filepath.Join(dir, "tools", "hook")}
	return newSystemHost(cfg, hostPaths{binary: filepath.Join(dir, "bin", "codename-server"), state: filepath.Join(dir, "state"),
		systemctl: filepath.Join(dir, "tools", "systemctl"), progress: filepath.Join(dir, "run", "attempt.json")})
}

func drive(dir, mode, kill, deadline string) int {
	until, err := time.Parse(time.RFC3339Nano, deadline)
	if err != nil {
		return 2
	}
	run := Coordinator{
		Host:  killingHost{SystemHost: fixtureHost(dir), kill: kill},
		Fence: DatabaseFence{Store: fileFence{path: filepath.Join(dir, "fence.json"), kill: kill}, Installation: fixtureInstallation},
		Now:   time.Now,
	}
	view := binaryView{update.Release{Version: nextVersion, MinSafeVersion: priorVersion, PublishedAt: until.Add(-120 * time.Hour), CompatibleUntil: until}}
	if mode == "revert" {
		err = run.Revert(context.Background(), view)
	} else {
		err = run.Apply(context.Background(), view, false)
	}
	fmt.Print(outcome(err))
	return 0
}

func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	var tags []string
	for _, known := range []struct {
		name string
		err  error
	}{{"interrupted", ErrInterrupted}, {"locked", ErrLocked}, {"compatibility", ErrCompatibility}} {
		if errors.Is(err, known.err) {
			tags = append(tags, known.name)
		}
	}
	if tags == nil {
		return "error: " + err.Error()
	}
	return strings.Join(tags, "+")
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// testExecutable copies the test binary once with a mode that execargv
// accepts whatever the caller's umask is.
func testExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := readIn(filepath.Dir(exe), filepath.Base(exe))
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(privateDir(t), "upgrade.test")
	if err := os.WriteFile(copied, binary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(copied, 0o755); err != nil {
		t.Fatal(err)
	}
	return copied
}

// fixture lays out tools/{hook,systemctl}, bin/codename-server and private
// state and runtime directories.
func fixture(t *testing.T, exe string) string {
	t.Helper()
	dir := privateDir(t)
	for _, sub := range []string{"tools", "bin", "state", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"hook", "systemctl"} {
		if err := os.Link(exe, filepath.Join(dir, "tools", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := update.WriteFile(filepath.Join(dir, "bin", "codename-server"), fixtureBinary(priorVersion), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func lines(t *testing.T, dir, name string) []string {
	t.Helper()
	raw, err := readIn(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func TestUPF11SystemHost(t *testing.T) {
	exe := testExecutable(t)
	dir := fixture(t, exe)
	host := fixtureHost(dir)
	ctx := t.Context()
	if err := host.Step(ctx, "preflight", nextVersion); err != nil {
		t.Fatal(err)
	}
	if err := host.Step(ctx, "health", nextVersion); err != nil {
		t.Fatal(err)
	}
	candidate := fixtureBinary(nextVersion)
	if err := host.Expand(ctx, nextVersion, candidate); err != nil {
		t.Fatalf("expand with the verified candidate: %v", err)
	}
	sum := sha256.Sum256(candidate)
	want := []string{"preflight " + nextVersion, "health " + nextVersion,
		"expand " + nextVersion + " " + filepath.Join(dir, "state", "candidate") + " " + hex.EncodeToString(sum[:])}
	if got := lines(t, dir, "hook.log"); !reflect.DeepEqual(got, want) {
		t.Fatalf("hook argv\n got %q\nwant %q", got, want)
	}
	if got := lines(t, dir, "restart.log"); !reflect.DeepEqual(got, []string{"restart"}) {
		t.Fatalf("server restarts: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "state", "candidate")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged candidate outlived expand: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fail"), []byte("backup "+nextVersion), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := host.Step(ctx, "backup", nextVersion); !errors.Is(err, execargv.ErrRun) {
		t.Fatalf("failed hook: %v", err)
	}
	for _, args := range [][]string{{"rollout", nextVersion}, {"backup", "1.1"}, {"expand", nextVersion},
		{"expand", nextVersion, filepath.Join(dir, "other"), hex.EncodeToString(sum[:])}, {"expand", nextVersion, host.candidate, "abcd"}} {
		if err := invoke(ctx, host.hook, args...); !errors.Is(err, execargv.ErrArgs) {
			t.Errorf("hook argv %q: %v", args, err)
		}
	}
	missing := host
	missing.hook.Path = filepath.Join(dir, "tools", "absent")
	if err := missing.Step(ctx, "preflight", nextVersion); !errors.Is(err, execargv.ErrPolicy) {
		t.Fatalf("missing hook: %v", err)
	}
	if err := host.Activate(candidate); err != nil {
		t.Fatal(err)
	}
	if active, err := host.ActiveDigest(); err != nil || active != sum {
		t.Fatalf("active digest: %x %v", active, err)
	}
}

func TestUPF11SystemHostJournal(t *testing.T) {
	dir := privateDir(t)
	if err := os.Mkdir(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	host := fixtureHost(dir)
	if j, err := host.Load(); err != nil || !reflect.DeepEqual(j, Journal{Current: priorVersion}) {
		t.Fatalf("missing journal: %+v %v", j, err)
	}
	saved := Journal{Current: nextVersion, Prior: Target{priorVersion, digest(priorVersion)}, CompatibleUntil: time.Unix(1700000000, 0).UTC(),
		Attempt: Attempt{ID: work.ID{2}, Target: Target{laterVersion, digest(laterVersion)}, Stage: stageExpand, Outcome: Outcome{Action: Failed, Stage: "expand", Lock: true}}}
	if err := host.Save(saved); err != nil {
		t.Fatal(err)
	}
	if j, err := host.Load(); err != nil || !reflect.DeepEqual(j, saved) {
		t.Fatalf("journal round trip: %+v %v", j, err)
	}
	for _, raw := range []string{"{", `{"current":"1.0"}`} {
		if err := update.WriteFile(host.journal, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := host.Load(); !errors.Is(err, update.ErrPolicy) {
			t.Fatalf("invalid journal %s: %v", raw, err)
		}
	}
}

// R6DV-016: the notice names only a newer release that is not recalled.
func TestUPF07ReleaseNotice(t *testing.T) {
	path := filepath.Join(privateDir(t), "available.json")
	now := time.Now()
	latest := update.Release{Version: nextVersion, MinSafeVersion: priorVersion}
	if err := PublishNotice(path, latest, now.Add(time.Hour), priorVersion); err != nil {
		t.Fatal(err)
	}
	if notice := ReadNotice(path, now); notice.Version != nextVersion || notice.MinSafeVersion != priorVersion {
		t.Fatalf("newer release notice: %+v", notice)
	}
	if notice := ReadNotice(path, now.Add(time.Hour)); notice != (Notice{}) {
		t.Fatalf("expired notice: %+v", notice)
	}
	recalled := latest
	recalled.Recalled = true
	for name, scenario := range map[string]struct {
		release   update.Release
		installed string
	}{"installed": {latest, nextVersion}, "older": {latest, laterVersion}, "recalled": {recalled, priorVersion}} {
		if err := PublishNotice(path, latest, now.Add(time.Hour), priorVersion); err != nil {
			t.Fatal(err)
		}
		if err := PublishNotice(path, scenario.release, now.Add(time.Hour), scenario.installed); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: notice kept: %v", name, err)
		}
	}
	if err := RemoveRuntimeFile(filepath.Join(path, "missing", "available.json")); err != nil {
		t.Fatalf("missing runtime directory: %v", err)
	}
}

func readProgress(t *testing.T, path string) Progress {
	t.Helper()
	raw, err := update.ReadFile(path, 4096)
	var progress Progress
	if err == nil {
		err = json.Unmarshal(raw, &progress)
	}
	if err != nil {
		t.Fatal(err)
	}
	return progress
}

// R6DV-011: the progress file mirrors the open attempt, a live run refreshes
// it, and the API accepts it only up to five minutes ahead.
func TestUPF11ProgressFile(t *testing.T) {
	dir := privateDir(t)
	runtime := filepath.Join(dir, "run")
	umask := syscall.Umask(0o077)
	err := PrepareRuntime(runtime)
	syscall.Umask(umask)
	if info, statErr := os.Stat(runtime); err != nil || statErr != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("runtime directory: %v %v", err, statErr)
	}
	if err := PrepareRuntime(runtime); err != nil {
		t.Fatalf("existing runtime directory: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	host := fixtureHost(dir)
	path := host.progress.path
	open := Journal{Current: priorVersion, Attempt: Attempt{ID: work.ID{2}, Target: Target{nextVersion, digest(nextVersion)}, Stage: stageBackup}}
	if err := host.Save(open); err != nil {
		t.Fatal(err)
	}
	first := readProgress(t, path)
	if first.Attempt != open.Attempt.ID || first.Version != nextVersion || first.Stage != stageBackup || !ReadProgress(path, time.Now()) {
		t.Fatalf("open attempt: %+v", first)
	}
	host.progress.every = 10 * time.Millisecond
	stop := host.KeepAlive(t.Context())
	for deadline := time.Now().Add(5 * time.Second); !readProgress(t, path).ExpiresAt.After(first.ExpiresAt); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the live run did not refresh its progress")
		}
	}
	stop()
	if err := host.Save(Journal{Current: priorVersion}); err != nil {
		t.Fatal(err)
	}
	host.progress.refresh()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a settled journal kept the progress file: %v", err)
	}
	for _, expires := range []time.Duration{0, progressLifetime + time.Minute, time.Minute} {
		raw, err := json.Marshal(Progress{Attempt: open.Attempt.ID, Version: nextVersion, Stage: stageBackup, ExpiresAt: time.Now().Add(expires)})
		if err == nil {
			err = update.WriteFile(path, raw, 0o644)
		}
		if err != nil || ReadProgress(path, time.Now()) != (expires == time.Minute) {
			t.Fatalf("progress expiring in %v: %v", expires, err)
		}
	}
	if _, err := fixtureHost(dir).Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a run without an open attempt kept a leftover progress file: %v", err)
	}
}

// R6DV-011: the hook sees the run as live from the fence start to the health
// check. A partial expand failure removes the file with the hold kept, and a
// killed run's file stops counting five minutes after its last refresh or at
// a reboot, until the next run closes the attempt.
func TestUPF11ProgressRuns(t *testing.T) {
	exe := testExecutable(t)
	until := time.Now().Add(72 * time.Hour)
	normal := fixture(t, exe)
	if got := runDriver(t, exe, normal, "apply", "", until); got != "ok" {
		t.Fatalf("upgrade: %s", got)
	}
	want := []string{"preflight none", "backup live", "expand live", "health live"}
	if got := lines(t, normal, "progress.log"); !reflect.DeepEqual(got, want) || inspect(t, normal).progress {
		t.Fatalf("progress seen by the hook\n got %q\nwant %q", got, want)
	}
	failed := fixture(t, exe)
	if err := os.WriteFile(filepath.Join(failed, "fail"), []byte("expand "+nextVersion), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runDriver(t, exe, failed, "apply", "", until); !strings.HasPrefix(got, "error: ") {
		t.Fatalf("partial expand failure: %s", got)
	}
	if state := inspect(t, failed); !state.locked || state.open || state.progress {
		t.Fatalf("partial expand failure: %+v", state)
	}
	for _, reboot := range []bool{false, true} {
		killed := fixture(t, exe)
		if err := os.WriteFile(filepath.Join(killed, "kill"), []byte("expand "+nextVersion), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := runDriver(t, exe, killed, "apply", "", until); got != "killed" {
			t.Fatalf("the crash point was not reached: %s", got)
		}
		path := filepath.Join(killed, "run", "attempt.json")
		now := time.Now()
		if progress := readProgress(t, path); progress.Stage != stageExpand || progress.Version != nextVersion ||
			!ReadProgress(path, now) || ReadProgress(path, now.Add(progressLifetime)) {
			t.Fatalf("killed run progress: %+v", progress)
		}
		if reboot {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(killed, "kill")); err != nil {
			t.Fatal(err)
		}
		if got := runDriver(t, exe, killed, "apply", "", until); got != "interrupted+locked" {
			t.Fatalf("recovery: %s", got)
		}
		if state := inspect(t, killed); !state.locked || state.open || state.progress {
			t.Fatalf("recovered expand crash: %+v", state)
		}
	}
}

func TestUPF11DatabaseFence(t *testing.T) {
	store := fileFence{path: filepath.Join(privateDir(t), "fence.json")}
	fence := DatabaseFence{Store: store, Installation: fixtureInstallation}
	ctx := t.Context()
	event := Audit{ID: work.ID{3}, Action: Started, Version: nextVersion, Stage: "backup"}
	if err := fence.Begin(ctx, event, false); err != nil {
		t.Fatal(err)
	}
	if err := fence.Begin(ctx, event, false); !errors.Is(err, ports.ErrUpgradeFence) {
		t.Fatalf("second begin on a held installation: %v", err)
	}
	if err := fence.Finish(ctx, event, true); err != nil {
		t.Fatal(err)
	}
	if locked, err := fence.Locked(ctx); err != nil || !locked {
		t.Fatalf("failed attempt released the hold: %v %v", locked, err)
	}
	if err := fence.Finish(ctx, event, false); err != nil {
		t.Fatal(err)
	}
	if err := fence.Finish(ctx, event, false); !errors.Is(err, ports.ErrUpgradeFence) {
		t.Fatalf("finish without a hold: %v", err)
	}
	if err := fence.Reject(ctx, event); err != nil {
		t.Fatal(err)
	}
	record, err := store.load()
	if err != nil {
		t.Fatal(err)
	}
	record.Locked, record.Restoring = true, true
	if err := store.store(record); err != nil {
		t.Fatal(err)
	}
	if err := fence.Begin(ctx, event, true); !errors.Is(err, ports.ErrUpgradeFence) {
		t.Fatalf("begin under a restore lock: %v", err)
	}
	if err := fence.Finish(ctx, event, false); err != nil {
		t.Fatalf("finish under a restore lock: %v", err)
	}
	if record, err = store.load(); err != nil || len(record.Events) != 5 || slices.ContainsFunc(record.Installations, func(id work.ID) bool { return id != fixtureInstallation }) {
		t.Fatalf("fence record: %+v %v", record, err)
	}
}

type observed struct {
	binary                 string
	locked, open, progress bool
	trail, hooks           []string
	restarts               int
	temps                  []string
}

func inspect(t *testing.T, dir string) observed {
	t.Helper()
	raw, err := readIn(dir, filepath.Join("bin", "codename-server"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := fileFence{path: filepath.Join(dir, "fence.json")}.load()
	if err != nil {
		t.Fatal(err)
	}
	j, err := fixtureHost(dir).load()
	if err != nil {
		t.Fatal(err)
	}
	_, progress := os.Lstat(filepath.Join(dir, "run", "attempt.json"))
	state := observed{
		binary: strings.TrimPrefix(string(raw), "\x7fELF codename-server "), locked: record.Locked, open: j.Attempt != (Attempt{}),
		progress: progress == nil, trail: trailOf(record.Events), hooks: lines(t, dir, "hook.log"), restarts: len(lines(t, dir, "restart.log")),
	}
	for _, sub := range []string{"bin", "state", "."} {
		matches, _ := filepath.Glob(filepath.Join(dir, sub, ".update-*"))
		state.temps = append(state.temps, matches...)
	}
	return state
}

func runDriver(t *testing.T, exe, dir, mode, kill string, until time.Time) string {
	t.Helper()
	args := []string{driverArg, dir, mode, kill, until.Format(time.RFC3339Nano)}
	driver, err := execargv.Approve(execargv.Policy{
		Path: exe, Directory: dir, Timeout: time.Minute, MaxOutput: 64 << 10,
		AllowArgs: func(v []string) bool { return slices.Equal(v, args) },
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := driver.Run(t.Context(), nil, args...)
	var exited interface{ Sys() any }
	if errors.As(err, &exited) {
		if status, ok := exited.Sys().(syscall.WaitStatus); ok && status.Signaled() && status.Signal() == syscall.SIGKILL {
			return "killed"
		}
	}
	if err != nil {
		t.Fatalf("driver: %v", err)
	}
	return string(result.Stdout)
}

func prefixed(items []string, prefix string) int {
	n := 0
	for _, item := range items {
		if strings.HasPrefix(item, prefix) {
			n++
		}
	}
	return n
}

// R6DV-004 and R6DV-006: a real process is killed at every window of the
// transition, and the next run closes the attempt through the production
// host and fence adapters.
func TestUPF11SigkillRecovery(t *testing.T) {
	exe := testExecutable(t)
	until := time.Now().Add(72 * time.Hour)
	started := "#1:started@backup"
	for _, scenario := range []sigkill{
		{"during-preflight", "", "preflight " + nextVersion, "", "ok", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"after-attempt-saved", "save:begin", "", "", "interrupted", priorVersion, false, nil},
		{"after-fence-begin", "begin", "", "", "interrupted", priorVersion, false, []string{started, "#1:failed@begin"}},
		{"during-backup", "", "backup " + nextVersion, "", "interrupted", priorVersion, false, []string{started, "#1:failed@backup"}},
		{"during-expand", "", "expand " + nextVersion, "", "interrupted+locked", priorVersion, true, []string{started, "#1:failed@expand"}},
		{"after-activate", "activate", "", "", "interrupted", priorVersion, false, []string{started, "#1:rolled_back@activate"}},
		{"during-health", "", "health " + nextVersion, "", "interrupted", priorVersion, false, []string{started, "#1:rolled_back@activate"}},
		{"outcome-before-fence", "save:outcome", "", "", "interrupted", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"after-fence-finish", "finish", "", "", "interrupted", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"during-rollback-health", "", "health " + priorVersion, "health " + nextVersion, "interrupted", priorVersion, false, []string{started, "#1:rolled_back@rollback"}},
	} {
		t.Run(scenario.name, func(t *testing.T) { scenario.check(t, exe, until) })
	}
}

// sigkill kills the driver at its own kill point or from the hook step hookKill;
// the hook step fail exits with an error.
type sigkill struct {
	name, kill, hookKill, fail string
	recovered, binary          string
	locked                     bool
	trail                      []string
}

func (scenario sigkill) check(t *testing.T, exe string, until time.Time) {
	dir := fixture(t, exe)
	for name, content := range map[string]string{"kill": scenario.hookKill, "fail": scenario.fail} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if crash := runDriver(t, exe, dir, "apply", scenario.kill, until); crash != "killed" {
		t.Fatalf("the crash point was not reached: %s", crash)
	}
	for _, name := range []string{"kill", "fail"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	recovered := runDriver(t, exe, dir, "apply", "", until)
	state := inspect(t, dir)
	if recovered != scenario.recovered || state.binary != scenario.binary || state.locked != scenario.locked || state.open || state.progress ||
		!reflect.DeepEqual(state.trail, scenario.trail) || len(state.temps) != 0 ||
		prefixed(state.hooks, "backup ") > 1 || prefixed(state.hooks, "expand ") > 1 {
		t.Fatalf("recovery %s: %+v", recovered, state)
	}
	if scenario.locked {
		if revert := runDriver(t, exe, dir, "revert", "", until); revert != "ok" {
			t.Fatalf("revert of a partial expand: %s", revert)
		}
	}
	if final := runDriver(t, exe, dir, "apply", "", until); final != "ok" {
		t.Fatalf("upgrade after recovery: %s", final)
	}
	if state := inspect(t, dir); state.binary != nextVersion || state.locked || state.open || state.progress || len(state.temps) != 0 {
		t.Fatalf("installation did not converge: %+v", state)
	}
}
