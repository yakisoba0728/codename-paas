//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	ConfigPath   = "/etc/codename/upgrade.json"
	StatePath    = "/var/lib/codename-upgrade"
	RuntimePath  = "/run/codename-upgrade"
	NoticePath   = RuntimePath + "/available.json"
	ProgressPath = RuntimePath + "/attempt.json"

	// progressLifetime is how long the API shows the write hold as an upgrade
	// in progress after the root tool last refreshed the progress file.
	progressLifetime = 5 * time.Minute

	// ExpandTimeout bounds one run of the candidate's migration executor.
	ExpandTimeout = 2 * time.Hour
	// ExitMigrationBusy is the exit status of "upgrade expand" when another
	// run holds the executor lock. It is part of the contract between the
	// installed tool and the candidate that it runs (D-036 3).
	ExitMigrationBusy = 75

	maxBinary = 256 << 20
)

// ErrCandidate reports a staged candidate that no longer matches the
// verified release or cannot be approved, so it never ran.
var ErrCandidate = errors.New("the staged candidate binary does not match the verified release")

type Config struct {
	Repository       update.Config `json:"release"`
	InstalledVersion string        `json:"installedVersion"`
	Hook             string        `json:"hook"`
	Migration        Migration     `json:"migration"`
	Auto             bool          `json:"auto"`
}

// Migration names the pinned goose tool and the migrator DSN file that the
// candidate's migration executor uses.
type Migration struct {
	Goose   string `json:"goose"`
	DSNFile string `json:"databaseDsnFile"`
}

func ReadConfig(path string) (Config, error) {
	raw, err := update.ReadFile(path, 16<<10)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil || !update.ValidVersion(cfg.InstalledVersion) ||
		!absolute(cfg.Migration.Goose) || !absolute(cfg.Migration.DSNFile) {
		return Config{}, update.ErrPolicy
	}
	return cfg, nil
}

func absolute(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path }

type SystemHost struct {
	binary, journal, candidate, initial string
	hook, restart                       execargv.Policy
	progress                            *progressFile
	// waiting receives the notice of a manual run that waits for another
	// migration run; a timer run has none and skips the round.
	waiting io.Writer
	retry   time.Duration
}

var serverUnits = []string{"restart", "codename-server@api.service", "codename-server@gateway.service", "codename-server@worker.service", "codename-server@signer.service"}

type hostPaths struct{ binary, state, systemctl, progress string }

// NewSystemHost approves the hook, systemctl and the candidate on every use,
// so that a missing or replaced program becomes an audited refusal. A manual
// run passes where to announce that it waits for another migration run.
func NewSystemHost(cfg Config, waiting io.Writer) SystemHost {
	host := newSystemHost(cfg, systemPaths)
	host.waiting = waiting
	return host
}

var systemPaths = hostPaths{binary: "/usr/local/bin/codename-server", state: StatePath, systemctl: "/usr/bin/systemctl", progress: ProgressPath}

// InstalledVersion reads the installed release from the transition journal.
func InstalledVersion(cfg Config) (string, error) {
	j, err := newSystemHost(cfg, systemPaths).load()
	return j.Current, err
}

func newSystemHost(cfg Config, paths hostPaths) SystemHost {
	return SystemHost{
		binary: paths.binary, journal: filepath.Join(paths.state, "transition.json"), candidate: filepath.Join(paths.state, "candidate"),
		initial: cfg.InstalledVersion, retry: 2 * time.Second,
		hook: execargv.Policy{
			Path: cfg.Hook, Directory: "/", Timeout: 30 * time.Minute, MaxOutput: 1 << 20, AllowArgs: hookArgs,
		},
		restart: execargv.Policy{
			Path: paths.systemctl, Directory: "/", Timeout: time.Minute, MaxOutput: 1 << 20,
			AllowArgs: func(args []string) bool { return slices.Equal(args, serverUnits) },
		},
		progress: &progressFile{path: paths.progress, every: time.Minute},
	}
}

// hookArgs admits "<step> <version>". The hook checks and backs up the
// installation but takes no part in expand (D-058 R6DV-008).
func hookArgs(args []string) bool {
	return len(args) == 2 && slices.Contains([]string{"preflight", "backup", "health"}, args[0]) && update.ValidVersion(args[1])
}

func invoke(ctx context.Context, policy execargv.Policy, args ...string) error {
	executable, err := execargv.Approve(policy)
	if err != nil {
		return err
	}
	_, err = executable.Run(ctx, nil, args...)
	return err
}

func (h SystemHost) Step(ctx context.Context, step, version string) error {
	if step == "health" {
		if err := invoke(ctx, h.restart, serverUnits...); err != nil {
			return err
		}
	}
	return invoke(ctx, h.hook, step, version)
}

// Stage keeps the verified candidate in the private state directory for Expand.
func (h SystemHost) Stage(binary []byte) error {
	return update.WriteFile(h.candidate, binary, 0o500)
}

// Expand runs the staged candidate's migration executor with a fixed argv
// and an empty environment once the file matches the TUF digest again
// (D-058 R6DV-008). When another run holds the executor lock, a timer run
// gives up and a manual run waits until the lock is free or it is cancelled.
func (h SystemHost) Expand(ctx context.Context, target Target) error {
	defer func() { _ = update.RemoveFile(h.candidate) }()
	args := []string{"upgrade", "expand", "--version", target.Version}
	for notified := false; ; notified = true {
		err := h.runCandidate(ctx, target.Digest, args)
		var exit interface{ ExitCode() int }
		if !errors.As(err, &exit) || exit.ExitCode() != ExitMigrationBusy {
			return err
		}
		if h.waiting == nil {
			return ports.ErrMigrationBusy
		}
		if !notified {
			_, _ = fmt.Fprintln(h.waiting, "upgrade: another migration run, or a database session that an interrupted run left, is in progress; waiting for it to end (interrupt to stop)")
		}
		select {
		case <-ctx.Done():
			return errors.Join(ports.ErrMigrationBusy, ctx.Err())
		case <-time.After(h.retry):
		}
	}
}

// runCandidate approves the staged file before it hashes it, so a file
// replaced after the check fails the approval at run time instead of running.
func (h SystemHost) runCandidate(ctx context.Context, digest [sha256.Size]byte, args []string) error {
	program, err := execargv.Approve(execargv.Policy{
		Path: h.candidate, Directory: "/", Timeout: ExpandTimeout, MaxOutput: 1 << 20,
		AllowArgs: func(v []string) bool { return slices.Equal(v, args) },
	})
	if err != nil {
		return errors.Join(ErrCandidate, err)
	}
	staged, err := update.ReadFile(h.candidate, maxBinary)
	if err != nil || sha256.Sum256(staged) != digest {
		return errors.Join(ErrCandidate, err)
	}
	_, err = program.Run(ctx, nil, args...)
	return err
}

func (h SystemHost) ActiveDigest() ([sha256.Size]byte, error) {
	current, err := update.ReadFile(h.binary, maxBinary)
	return sha256.Sum256(current), err
}

func (h SystemHost) Activate(binary []byte) error {
	return update.WriteFile(h.binary, binary, 0755)
}

// Load reads the journal and shows its open attempt as live, since this run
// now owns it. Without an open attempt it removes a leftover progress file.
func (h SystemHost) Load() (Journal, error) {
	j, err := h.load()
	if err == nil {
		h.progress.record(j)
	}
	return j, err
}

func (h SystemHost) load() (Journal, error) {
	raw, err := update.ReadFile(h.journal, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return Journal{Current: h.initial}, nil
	}
	if err != nil {
		return Journal{}, err
	}
	var result Journal
	if err := json.Unmarshal(raw, &result); err != nil || !update.ValidVersion(result.Current) {
		return Journal{}, update.ErrPolicy
	}
	return result, nil
}

func (h SystemHost) Save(j Journal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if err := update.WriteFile(h.journal, raw, 0600); err != nil {
		return err
	}
	h.progress.record(j)
	return nil
}

// KeepAlive refreshes the progress file every minute until stop is called.
func (h SystemHost) KeepAlive(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(h.progress.every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.progress.refresh()
			}
		}
	}()
	return func() { cancel(); <-done }
}

// Progress tells the API that a live root tool holds writes for an attempt
// (D-058 R6DV-011). It only changes what the API shows: a missing, stale or
// unwritable file shows the hold as upgrade-failed.
type Progress struct {
	Attempt   work.ID   `json:"attempt"`
	Version   string    `json:"version"`
	Stage     string    `json:"stage"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type progressFile struct {
	path  string
	every time.Duration
	mu    sync.Mutex
	open  *Progress
}

// record mirrors the journal: an open attempt is shown and a settled journal
// removes the file.
func (p *progressFile) record(j Journal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if j.Attempt.ID == (work.ID{}) {
		p.open = nil
		_ = RemoveRuntimeFile(p.path)
		return
	}
	p.open = &Progress{Attempt: j.Attempt.ID, Version: j.Attempt.Target.Version, Stage: j.Attempt.Stage}
	p.write()
}

func (p *progressFile) refresh() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open != nil {
		p.write()
	}
}

func (p *progressFile) write() {
	p.open.ExpiresAt = time.Now().Add(progressLifetime)
	if raw, err := json.Marshal(p.open); err == nil {
		_ = update.WriteFile(p.path, raw, 0o644)
	}
}

// ReadProgress reports whether the progress file shows a live attempt.
func ReadProgress(path string, now time.Time) bool {
	raw, err := update.ReadFile(path, 4096)
	var progress Progress
	return err == nil && json.Unmarshal(raw, &progress) == nil && progress.Attempt != (work.ID{}) &&
		update.ValidVersion(progress.Version) && now.Before(progress.ExpiresAt) && !progress.ExpiresAt.After(now.Add(progressLifetime))
}

type Notice struct {
	Version        string    `json:"version"`
	MinSafeVersion string    `json:"minSafeVersion"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

// PublishNotice shows a verified latest release that is newer than the
// installed one and not recalled, and removes the notice otherwise.
func PublishNotice(path string, latest update.Release, expiresAt time.Time, installed string) error {
	if latest.Recalled || update.CompareVersion(latest.Version, installed) <= 0 {
		return RemoveRuntimeFile(path)
	}
	raw, err := json.Marshal(Notice{latest.Version, latest.MinSafeVersion, expiresAt})
	if err != nil {
		return err
	}
	return update.WriteFile(path, raw, 0644)
}

// PrepareRuntime creates the directory of the files that the API reads. It
// opens the mode explicitly, so that no umask of a manual run hides them.
func PrepareRuntime(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	return os.Chmod(path, 0o755)
}

// RemoveRuntimeFile removes the release notice or the progress file. A
// missing runtime directory has neither.
func RemoveRuntimeFile(path string) error {
	if err := update.RemoveFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func ReadNotice(path string, now time.Time) Notice {
	raw, err := update.ReadFile(path, 4096)
	var notice Notice
	if err != nil || json.Unmarshal(raw, &notice) != nil || !now.Before(notice.ExpiresAt) ||
		!update.ValidVersion(notice.Version) || !update.ValidVersion(notice.MinSafeVersion) {
		return Notice{}
	}
	return notice
}
