//go:build linux

package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// The test binary doubles as the approved hook, the staged candidate, the
// systemctl, cosign and goose stand-ins and a coordinator process that is
// killed at a chosen point.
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
	case "candidate":
		os.Exit(fakeCandidate(root, os.Args[1:]))
	case "goose":
		os.Exit(fakeGoose(root, os.Args[1:]))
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
// and follows the swap, kill and fail instructions that the test leaves in the
// fixture root.
func fakeHook(root string, args []string) int {
	if appendLine(root, "hook.log", strings.Join(args, " ")) != 0 || recordProgress(root, args[0]) != 0 {
		return 3
	}
	step := strings.Join(args, " ")
	if swap, _ := readIn(root, "swap"); string(swap) == step {
		raw, err := readIn(root, filepath.Join("state", "candidate"))
		candidate := filepath.Join(root, "state", "candidate")
		if err != nil || os.Remove(candidate) != nil || os.WriteFile(candidate, append(raw, '!'), 0o500) != nil {
			return 4
		}
	}
	if kill, _ := readIn(root, "kill"); string(kill) == step {
		killFixtureProcess(os.Getppid())
		time.Sleep(100 * time.Millisecond)
	}
	if fail, _ := readIn(root, "fail"); string(fail) == step {
		return 1
	}
	return 0
}

// fakeCandidate stands in for the staged candidate's "upgrade expand". It
// records its argv and environment size, answers busy while the busy file
// counts down and follows the fail instruction and the kill instruction,
// which may ask for a terminal hangup instead of SIGKILL. A tool that dies
// must take it down at once.
func fakeCandidate(root string, args []string) int {
	if appendLine(root, "expand.log", fmt.Sprintf("%s env=%d", strings.Join(args, " "), len(os.Environ()))) != 0 || len(args) != 4 ||
		recordProgress(root, "expand") != 0 {
		return 3
	}
	if busy, err := readIn(root, "busy"); err == nil {
		if left, _ := strconv.Atoi(string(busy)); left > 0 {
			if os.WriteFile(filepath.Join(root, "busy"), []byte(strconv.Itoa(left-1)), 0o600) != nil {
				return 3
			}
			return ExitMigrationBusy
		}
	}
	step := "expand " + args[3]
	if kill, _ := readIn(root, "kill"); strings.TrimPrefix(string(kill), "hangup:") == step {
		if appendLine(root, "candidate.pid", strconv.Itoa(os.Getpid())) != 0 {
			return 3
		}
		if strings.HasPrefix(string(kill), "hangup:") {
			hangUpFixtureProcess(root, os.Getppid())
		} else {
			killFixtureProcess(os.Getppid())
		}
		time.Sleep(time.Minute)
	}
	if fail, _ := readIn(root, "fail"); string(fail) == step {
		return 1
	}
	return 0
}

// cancelOnNotice interrupts a waiting manual run once it announces the wait.
type cancelOnNotice context.CancelFunc

func (c cancelOnNotice) Write(p []byte) (int, error) {
	c()
	return len(p), nil
}

// recordProgress notes whether the API would show the run as live at step.
func recordProgress(root, step string) int {
	live := "none"
	if ReadProgress(filepath.Join(root, "run", "attempt.json"), time.Now()) {
		live = "live"
	}
	return appendLine(root, "progress.log", step+" "+live)
}

// fakeGoose stands in for the pinned goose tool. It records its argv, the
// mode and content of its env file and the migration files it received.
func fakeGoose(root string, args []string) int {
	if len(args) != 7 {
		return 2
	}
	info, err := os.Stat(args[1])
	env, readErr := os.ReadFile(args[1])
	names, globErr := filepath.Glob(filepath.Join(args[3], "*"))
	if err != nil || readErr != nil || globErr != nil {
		return 3
	}
	for i, name := range names {
		names[i] = filepath.Base(name)
	}
	if appendLine(root, "goose.log", strings.Join(args, " ")) != 0 || appendLine(root, "goose.log", fmt.Sprintf("env %o %q", info.Mode().Perm(), env)) != 0 ||
		appendLine(root, "goose.log", "sql "+strings.Join(names, " ")) != 0 {
		return 3
	}
	return 0
}

// exited waits until the process is gone or a zombie that waits for its reaper.
func exited(pid int) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if _, state, _ := strings.Cut(string(stat), ") "); err != nil || strings.HasPrefix(state, "Z") {
			return true
		}
	}
	return false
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

func killFixtureProcess(pid int) {
	if process, err := os.FindProcess(pid); err == nil {
		_ = process.Kill()
	}
}

const hangupTool = "/usr/bin/kill"

// hangUpFixtureProcess sends SIGHUP through fixed argv, as a closed terminal does.
func hangUpFixtureProcess(dir string, pid int) {
	args := []string{"-s", "HUP", strconv.Itoa(pid)}
	tool, err := execargv.Approve(execargv.Policy{
		Path: hangupTool, Directory: dir, Timeout: 2 * time.Second, MaxOutput: 1024,
		AllowArgs: func(v []string) bool { return slices.Equal(v, args) },
	})
	if err == nil {
		_, _ = tool.Run(context.Background(), nil, args...)
	}
}

// hangupUnavailable reports an inherited SIGHUP disposition of "ignore"
// (bit 0 of SigIgn) or a host without the fixed tool.
func hangupUnavailable() bool {
	if _, err := os.Stat(hangupTool); err != nil {
		return true
	}
	status, _ := os.ReadFile("/proc/self/status")
	for line := range strings.Lines(string(status)) {
		if mask, found := strings.CutPrefix(line, "SigIgn:"); found {
			ignored, err := strconv.ParseUint(strings.TrimSpace(mask), 16, 64)
			return err != nil || ignored&1 != 0
		}
	}
	return true
}

func die(kill, point string) {
	if kill == point {
		killFixtureProcess(os.Getpid())
		select {}
	}
}

type fenceRecord struct {
	Locked, Restoring bool
	Installations     []work.ID
	Events            []Audit
	// Xacts is each fence transaction's status; a killed run's open
	// transaction reads as aborted, as after PostgreSQL drops its connection.
	Xacts map[uint64]TransactionStatus
}

// fileFence keeps the SetUpgradeFence contract in a file: the hold changes
// only from the expected value, a beginning attempt also needs the
// installation to be free of restore and history locks, and the change
// commits only after record.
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

func (f fileFence) SetUpgradeFence(_ context.Context, installation, attempt work.ID, action, version, stage string, expected, next, beginning bool,
	durable func(uint64) error) error {
	record, err := f.load()
	if err != nil {
		return err
	}
	if record.Locked != expected || (beginning && record.Restoring) {
		return ports.ErrUpgradeFence
	}
	if record.Xacts == nil {
		record.Xacts = map[uint64]TransactionStatus{}
	}
	xact := uint64(len(record.Xacts) + 1)
	record.Xacts[xact] = TransactionAborted
	if err := f.store(record); err != nil {
		return err
	}
	point := "finish"
	if beginning {
		point = "begin"
	}
	if err := durable(xact); err != nil {
		return err
	}
	die(f.kill, point+"-record")
	record.Locked = next
	record.Installations = append(record.Installations, installation)
	record.Events = append(record.Events, Audit{ID: attempt, Action: action, Version: version, Stage: stage})
	record.Xacts[xact] = TransactionCommitted
	if err := f.store(record); err != nil {
		return err
	}
	die(f.kill, point)
	return nil
}

func (f fileFence) UpgradeTransaction(_ context.Context, xact uint64) (string, error) {
	record, err := f.load()
	status, ok := record.Xacts[xact]
	if !ok {
		status = TransactionAborted
	}
	return string(status), err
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

const binaryMarker = "\ncodename-server "

var (
	testBinary = sync.OnceValues(func() ([]byte, error) {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return readIn(filepath.Dir(exe), filepath.Base(exe))
	})
	fixtureDigests sync.Map
)

// fixtureBinary is the test executable with a release trailer, so a staged
// candidate runs as fakeCandidate and inspect can name the active release.
func fixtureBinary(version string) []byte {
	exe, err := testBinary()
	if err != nil {
		panic(err)
	}
	return append(slices.Clip(exe), binaryMarker+version...)
}

func fixtureDigest(version string) [sha256.Size]byte {
	if known, ok := fixtureDigests.Load(version); ok {
		return known.([sha256.Size]byte)
	}
	sum := sha256.Sum256(fixtureBinary(version))
	fixtureDigests.Store(version, sum)
	return sum
}

func (v binaryView) Latest() update.Release { return v.release }
func (v binaryView) Digest(version string) ([sha256.Size]byte, error) {
	if update.CompareVersion(version, v.release.MinSafeVersion) < 0 {
		return [sha256.Size]byte{}, update.ErrPolicy
	}
	return fixtureDigest(version), nil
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

// instruct leaves instruction files for the fake hook and candidate in the fixture root.
func instruct(t *testing.T, dir string, instructions map[string]string) {
	t.Helper()
	for name, content := range instructions {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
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
	sum := sha256.Sum256(candidate)
	if err := host.Stage(candidate); err != nil {
		t.Fatal(err)
	}
	if err := host.Expand(ctx, Target{nextVersion, sum}); err != nil {
		t.Fatalf("expand with the verified candidate: %v", err)
	}
	if got := lines(t, dir, "hook.log"); !reflect.DeepEqual(got, []string{"preflight " + nextVersion, "health " + nextVersion}) {
		t.Fatalf("hook argv: %q", got)
	}
	if got := lines(t, dir, "expand.log"); !reflect.DeepEqual(got, []string{"upgrade expand --version " + nextVersion + " env=0"}) {
		t.Fatalf("candidate argv and environment: %q", got)
	}
	if got := lines(t, dir, "restart.log"); !reflect.DeepEqual(got, []string{"restart"}) {
		t.Fatalf("server restarts: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "state", "candidate")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged candidate outlived expand: %v", err)
	}
	instruct(t, dir, map[string]string{"fail": "backup " + nextVersion})
	if err := host.Step(ctx, "backup", nextVersion); !errors.Is(err, execargv.ErrRun) {
		t.Fatalf("failed hook: %v", err)
	}
	for _, args := range [][]string{{"rollout", nextVersion}, {"backup", "1.1"}, {"expand", nextVersion},
		{"expand", nextVersion, host.candidate, hex.EncodeToString(sum[:])}} {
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

// R6DV-008 and R6DRO-003: the candidate runs only while it matches the
// verified digest. A busy executor lock makes a timer run give up at once and
// a manual run wait with one notice until the lock is free or it is cancelled.
func TestUPF11CandidateExpand(t *testing.T) {
	exe := testExecutable(t)
	candidate := fixtureBinary(nextVersion)
	target := Target{nextVersion, sha256.Sum256(candidate)}
	expand := func(t *testing.T, ctx context.Context, instructions map[string]string, waiting io.Writer, retry time.Duration) (string, error) {
		t.Helper()
		dir := fixture(t, exe)
		instruct(t, dir, instructions)
		host := fixtureHost(dir)
		host.waiting, host.retry = waiting, retry
		if err := host.Stage(candidate); err != nil {
			t.Fatal(err)
		}
		err := host.Expand(ctx, target)
		if _, statErr := os.Lstat(host.candidate); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("staged candidate outlived expand: %v", statErr)
		}
		return dir, err
	}
	t.Run("timer-skips", func(t *testing.T) {
		dir, err := expand(t, t.Context(), map[string]string{"busy": "1"}, nil, time.Millisecond)
		if !errors.Is(err, ports.ErrMigrationBusy) || len(lines(t, dir, "expand.log")) != 1 {
			t.Fatalf("busy timer run: %v", err)
		}
	})
	t.Run("manual-waits", func(t *testing.T) {
		var notices bytes.Buffer
		dir, err := expand(t, t.Context(), map[string]string{"busy": "2"}, &notices, time.Millisecond)
		if err != nil || len(lines(t, dir, "expand.log")) != 3 || strings.Count(notices.String(), "\n") != 1 {
			t.Fatalf("waiting manual run: %v %q", err, notices.String())
		}
	})
	t.Run("manual-cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if _, err := expand(t, ctx, map[string]string{"busy": "1"}, cancelOnNotice(cancel), time.Hour); !errors.Is(err, ports.ErrMigrationBusy) || !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled manual run: %v", err)
		}
	})
	t.Run("executor-failed", func(t *testing.T) {
		_, err := expand(t, t.Context(), map[string]string{"fail": "expand " + nextVersion}, nil, time.Millisecond)
		if !errors.Is(err, execargv.ErrRun) || errors.Is(err, ports.ErrMigrationBusy) || errors.Is(err, ErrCandidate) {
			t.Fatalf("failed executor: %v", err)
		}
	})
	t.Run("swapped-before-expand", func(t *testing.T) {
		dir := fixture(t, exe)
		instruct(t, dir, map[string]string{"swap": "backup " + nextVersion})
		until := time.Now().Add(72 * time.Hour)
		run := Coordinator{
			Host: fixtureHost(dir), Now: time.Now,
			Fence: DatabaseFence{Store: fileFence{path: filepath.Join(dir, "fence.json")}, Installation: fixtureInstallation},
		}
		view := binaryView{update.Release{Version: nextVersion, MinSafeVersion: priorVersion, PublishedAt: until.Add(-120 * time.Hour), CompatibleUntil: until}}
		err := run.Apply(t.Context(), view, false)
		state := inspect(t, dir)
		if !errors.Is(err, ErrCandidate) || state.locked || state.open || state.binary != priorVersion || state.expands != nil ||
			!reflect.DeepEqual(state.trail, []string{"#1:started@backup", "#1:failed@verification"}) {
			t.Fatalf("candidate swapped before expand: %v %+v", err, state)
		}
	})
}

// R6DV-008: goose receives the embedded SQL and the migrator URL through a
// private env file, never through its argv, and none of them stays behind.
// FV-R6D-002: the URL bounds goose's lock waits whatever the DSN names.
func TestUPF11ApplyMigrations(t *testing.T) {
	const raw = "postgres://migrator_login:p%24ss@db.internal:5432/codename?sslmode=verify-full&options=-csearch_path%3Dx&lock_timeout=0"
	dsn, err := GooseDSN(raw, "codename_migrator")
	if err != nil || dsn != "postgres://migrator_login:p%24ss@db.internal:5432/codename?lock_timeout=1min&options=-crole%3Dcodename_migrator&sslmode=verify-full" {
		t.Fatalf("goose DSN: %q %v", dsn, err)
	}
	for _, bad := range []string{"host=db user=migrator_login", "mysql://migrator_login@db/codename", "postgres://migrator_login:p$ss@db/codename",
		"postgres://migrator_login@db/codename#x", "postgres://migrator_login:'p'@db/codename", "postgres://migrator_login@db/codename?x=a b"} {
		if _, err := GooseDSN(bad, "codename_migrator"); !errors.Is(err, ErrMigrationDSN) {
			t.Errorf("accepted %q: %v", bad, err)
		}
	}
	exe := testExecutable(t)
	dir := fixture(t, exe)
	goose := filepath.Join(dir, "tools", "goose")
	if err := os.Link(exe, goose); err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"0001_init.sql": {Data: []byte("-- +goose Up\n")}, "0002_next.sql": {Data: []byte("-- +goose Up\n")}}
	if err := ApplyMigrations(t.Context(), goose, dsn, files); err != nil {
		t.Fatal(err)
	}
	got := lines(t, dir, "goose.log")
	if len(got) != 3 {
		t.Fatalf("goose run: %q", got)
	}
	args := strings.Fields(got[0])
	if len(args) != 7 || args[0] != "-env" || filepath.Base(args[1]) != "goose.env" || args[2] != "-dir" ||
		args[3] != filepath.Join(filepath.Dir(args[1]), "sql") || !slices.Equal(args[4:], []string{"-table", "codename_migrations.goose_db_version", "up"}) ||
		got[1] != fmt.Sprintf("env 600 %q", "GOOSE_DRIVER=postgres\nGOOSE_DBSTRING="+dsn+"\n") || got[2] != "sql 0001_init.sql 0002_next.sql" {
		t.Fatalf("goose run: %q", got)
	}
	if _, err := os.Lstat(filepath.Dir(args[1])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the goose work directory stayed: %v", err)
	}
}

// The candidate's executor reads the goose tool and the migrator DSN file
// from the tool's configuration, so the tool refuses a configuration without them.
func TestUPF11MigrationConfig(t *testing.T) {
	path := filepath.Join(privateDir(t), "upgrade.json")
	for config, valid := range map[string]bool{
		`{"installedVersion":"v1.0.0","migration":{"goose":"/usr/local/libexec/codename/goose","databaseDsnFile":"/etc/codename/migrator.dsn"}}`: true,
		`{"installedVersion":"v1.0.0"}`: false,
		`{"installedVersion":"v1.0.0","migration":{"goose":"goose","databaseDsnFile":"/etc/codename/migrator.dsn"}}`:                     false,
		`{"installedVersion":"v1.0.0","migration":{"goose":"/usr/local/libexec/codename/goose","databaseDsnFile":"/etc/codename/../x"}}`: false,
	} {
		if err := update.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := ReadConfig(path)
		if valid != (err == nil) || (valid && cfg.Migration != Migration{Goose: "/usr/local/libexec/codename/goose", DSNFile: "/etc/codename/migrator.dsn"}) {
			t.Fatalf("%s: %+v %v", config, cfg, err)
		}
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

// progressAfter reports whether the progress file expires after since. The
// live run renames a new file into place every 10 ms; a read that meets the
// rename between its Lstat and open is refused as a swapped file and reports
// false, and the poll reads again instead of failing.
func progressAfter(path string, since time.Time) bool {
	raw, err := update.ReadFile(path, 4096)
	var progress Progress
	return err == nil && json.Unmarshal(raw, &progress) == nil && progress.ExpiresAt.After(since)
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
	err := PrepareRuntime(runtime)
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
	for deadline := time.Now().Add(5 * time.Second); !progressAfter(path, first.ExpiresAt); time.Sleep(5 * time.Millisecond) {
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
// check, and a partial expand failure removes the file with the hold kept.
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
	instruct(t, failed, map[string]string{"fail": "expand " + nextVersion})
	if got := runDriver(t, exe, failed, "apply", "", until); !strings.HasPrefix(got, "error: ") {
		t.Fatalf("partial expand failure: %s", got)
	}
	if state := inspect(t, failed); !state.locked || state.open || state.progress {
		t.Fatalf("partial expand failure: %+v", state)
	}
}

// R6DV-011: a killed run's progress file stops counting five minutes after
// its last refresh or at a reboot, until the next run closes the attempt.
func TestUPF11ProgressKilledRuns(t *testing.T) {
	exe := testExecutable(t)
	until := time.Now().Add(72 * time.Hour)
	for _, reboot := range []bool{false, true} {
		killed := fixture(t, exe)
		instruct(t, killed, map[string]string{"kill": "expand " + nextVersion})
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

// R6DRO-001: each fence change hands its transaction to the attempt record
// before it commits, and a record that fails rolls the change back.
func TestUPF11DatabaseFence(t *testing.T) {
	store := fileFence{path: filepath.Join(privateDir(t), "fence.json")}
	fence := DatabaseFence{Store: store, Installation: fixtureInstallation}
	ctx := t.Context()
	var xacts []uint64
	durable := func(xact uint64) error {
		xacts = append(xacts, xact)
		return nil
	}
	event := Audit{ID: work.ID{3}, Action: Started, Version: nextVersion, Stage: "backup"}
	revert := Audit{ID: work.ID{4}, Action: Started, Version: priorVersion, Stage: "revert"}
	if err := fence.Begin(ctx, event, false, durable); err != nil {
		t.Fatal(err)
	}
	if err := fence.Begin(ctx, revert, false, durable); !errors.Is(err, ports.ErrUpgradeFence) {
		t.Fatalf("second begin on a held installation: %v", err)
	}
	if err := fence.Finish(ctx, event, true, durable); err != nil {
		t.Fatal(err)
	}
	if locked, err := fence.Locked(ctx); err != nil || !locked {
		t.Fatalf("failed attempt released the hold: %v %v", locked, err)
	}
	if err := fence.Begin(ctx, revert, true, func(uint64) error { return errInjected }); !errors.Is(err, errInjected) {
		t.Fatalf("begin without a durable record: %v", err)
	}
	if err := fence.Begin(ctx, revert, true, durable); err != nil {
		t.Fatal(err)
	}
	if err := fence.Finish(ctx, revert, false, durable); err != nil {
		t.Fatal(err)
	}
	if err := fence.Finish(ctx, revert, false, durable); !errors.Is(err, ports.ErrUpgradeFence) {
		t.Fatalf("finish without a hold: %v", err)
	}
	for i, want := range []TransactionStatus{TransactionCommitted, TransactionCommitted, TransactionAborted, TransactionCommitted, TransactionCommitted, TransactionAborted} {
		xact := uint64(i) + 1
		if status, err := fence.Transaction(ctx, xact); err != nil || status != want || (want == TransactionCommitted) != slices.Contains(xacts, xact) {
			t.Fatalf("transaction %d: %q %v; recorded %v", xact, status, err, xacts)
		}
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
	if err := fence.Begin(ctx, event, true, durable); !errors.Is(err, ports.ErrUpgradeFence) {
		t.Fatalf("begin under a restore lock: %v", err)
	}
	if err := fence.Finish(ctx, event, false, durable); err != nil {
		t.Fatalf("finish under a restore lock: %v", err)
	}
	if record, err := store.load(); err != nil || len(record.Events) != 6 || slices.ContainsFunc(record.Installations, func(id work.ID) bool { return id != fixtureInstallation }) {
		t.Fatalf("fence record: %+v %v", record, err)
	}
}

type observed struct {
	binary                 string
	locked, open, progress bool
	trail, hooks, expands  []string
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
		binary: string(raw[bytes.LastIndex(raw, []byte(binaryMarker))+len(binaryMarker):]), locked: record.Locked, open: j.Attempt != (Attempt{}),
		progress: progress == nil, trail: trailOf(record.Events), hooks: lines(t, dir, "hook.log"), expands: lines(t, dir, "expand.log"),
		restarts: len(lines(t, dir, "restart.log")),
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
	var exited interface{ String() string }
	if errors.As(err, &exited) && slices.Contains([]string{"signal: killed", "signal: hangup"}, exited.String()) {
		return "killed"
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
// host and fence adapters. R6DRO-001: a fence transaction killed after its
// durable record and before COMMIT is committed again, and one killed after
// COMMIT is not. R6DRO-003: the candidate's executor dies with the tool,
// whether it is killed or its terminal hangs up.
func TestUPF11SigkillRecovery(t *testing.T) {
	exe := testExecutable(t)
	until := time.Now().Add(72 * time.Hour)
	started := "#1:started@backup"
	for _, scenario := range []sigkill{
		{"during-preflight", "", "preflight " + nextVersion, "", "ok", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"after-attempt-saved", "save:begin", "", "", "interrupted", priorVersion, false, nil},
		{"before-fence-begin-commit", "begin-record", "", "", "interrupted", priorVersion, false, nil},
		{"after-fence-begin", "begin", "", "", "interrupted", priorVersion, false, []string{started, "#1:failed@begin"}},
		{"during-backup", "", "backup " + nextVersion, "", "interrupted", priorVersion, false, []string{started, "#1:failed@backup"}},
		{"during-expand", "", "expand " + nextVersion, "", "interrupted+locked", priorVersion, true, []string{started, "#1:failed@expand"}},
		{"hangup-during-expand", "", "hangup:expand " + nextVersion, "", "interrupted+locked", priorVersion, true, []string{started, "#1:failed@expand"}},
		{"before-locked-finish-commit", "finish-record", "", "expand " + nextVersion, "interrupted+locked", priorVersion, true, []string{started, "#1:failed@expand"}},
		{"after-locked-finish", "finish", "", "expand " + nextVersion, "interrupted+locked", priorVersion, true, []string{started, "#1:failed@expand"}},
		{"after-activate", "activate", "", "", "interrupted", priorVersion, false, []string{started, "#1:rolled_back@activate"}},
		{"during-health", "", "health " + nextVersion, "", "interrupted", priorVersion, false, []string{started, "#1:rolled_back@activate"}},
		{"outcome-before-fence", "save:outcome", "", "", "interrupted", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"before-fence-finish-commit", "finish-record", "", "", "interrupted", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"after-fence-finish", "finish", "", "", "interrupted", nextVersion, false, []string{started, "#1:succeeded@health"}},
		{"during-rollback-health", "", "health " + priorVersion, "health " + nextVersion, "interrupted", priorVersion, false, []string{started, "#1:rolled_back@rollback"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			if strings.HasPrefix(scenario.hookKill, "hangup:") && hangupUnavailable() {
				t.Skip("SIGHUP is ignored or cannot be sent here, so a closed terminal would not stop the tool")
			}
			scenario.check(t, exe, until)
		})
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
	instruct(t, dir, map[string]string{"kill": scenario.hookKill, "fail": scenario.fail})
	if crash := runDriver(t, exe, dir, "apply", scenario.kill, until); crash != "killed" {
		t.Fatalf("the crash point was not reached: %s", crash)
	}
	for _, pid := range lines(t, dir, "candidate.pid") {
		if id, err := strconv.Atoi(pid); err != nil || !exited(id) {
			t.Fatalf("the candidate %s outlived the stopped tool", pid)
		}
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
		prefixed(state.hooks, "backup ") > 1 || len(state.expands) > 1 {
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
