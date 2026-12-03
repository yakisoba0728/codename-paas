//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
)

const (
	ConfigPath = "/etc/codename/upgrade.json"
	StatePath  = "/var/lib/codename-upgrade"
	NoticePath = "/run/codename-upgrade/available.json"
)

type Config struct {
	Repository       update.Config `json:"release"`
	InstalledVersion string        `json:"installedVersion"`
	Hook             string        `json:"hook"`
	Auto             bool          `json:"auto"`
}

func ReadConfig(path string) (Config, error) {
	raw, err := update.ReadFile(path, 16<<10)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil || !update.ValidVersion(cfg.InstalledVersion) {
		return Config{}, update.ErrPolicy
	}
	return cfg, nil
}

type SystemHost struct {
	binary, journal, candidate, initial string
	hook, restart                       execargv.Policy
}

var serverUnits = []string{"restart", "codename-server@api.service", "codename-server@gateway.service", "codename-server@worker.service", "codename-server@signer.service"}

type hostPaths struct{ binary, state, systemctl string }

// NewSystemHost approves the hook and systemctl on every use, so that a
// missing or replaced hook becomes an audited preflight refusal.
func NewSystemHost(cfg Config) SystemHost {
	return newSystemHost(cfg, hostPaths{binary: "/usr/local/bin/codename-server", state: StatePath, systemctl: "/usr/bin/systemctl"})
}

func newSystemHost(cfg Config, paths hostPaths) SystemHost {
	candidate := filepath.Join(paths.state, "candidate")
	return SystemHost{
		binary: paths.binary, journal: filepath.Join(paths.state, "transition.json"), candidate: candidate, initial: cfg.InstalledVersion,
		hook: execargv.Policy{
			Path: cfg.Hook, Directory: "/", Timeout: 30 * time.Minute, MaxOutput: 1 << 20,
			AllowArgs: func(args []string) bool { return hookArgs(args, candidate) },
		},
		restart: execargv.Policy{
			Path: paths.systemctl, Directory: "/", Timeout: time.Minute, MaxOutput: 1 << 20,
			AllowArgs: func(args []string) bool { return slices.Equal(args, serverUnits) },
		},
	}
}

// hookArgs admits "<step> <version>" and "expand <version> <candidate> <sha256>".
func hookArgs(args []string, candidate string) bool {
	switch len(args) {
	case 2:
		return slices.Contains([]string{"preflight", "backup", "health"}, args[0]) && update.ValidVersion(args[1])
	case 4:
		digest, err := hex.DecodeString(args[3])
		return args[0] == "expand" && update.ValidVersion(args[1]) && args[2] == candidate && err == nil && len(digest) == sha256.Size
	}
	return false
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

// Expand stages the verified candidate in the private state directory and
// gives the hook its path and digest, so that expand DDL comes from it.
func (h SystemHost) Expand(ctx context.Context, version string, binary []byte) error {
	if err := update.WriteFile(h.candidate, binary, 0o500); err != nil {
		return err
	}
	defer func() { _ = update.RemoveFile(h.candidate) }()
	digest := sha256.Sum256(binary)
	return invoke(ctx, h.hook, "expand", version, h.candidate, hex.EncodeToString(digest[:]))
}

func (h SystemHost) ActiveDigest() ([sha256.Size]byte, error) {
	current, err := update.ReadFile(h.binary, 256<<20)
	return sha256.Sum256(current), err
}

func (h SystemHost) Activate(binary []byte) error {
	return update.WriteFile(h.binary, binary, 0755)
}

func (h SystemHost) Load() (Journal, error) {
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
	return update.WriteFile(h.journal, raw, 0600)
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
		return RemoveNotice(path)
	}
	raw, err := json.Marshal(Notice{latest.Version, latest.MinSafeVersion, expiresAt})
	if err != nil {
		return err
	}
	return update.WriteFile(path, raw, 0644)
}

// RemoveNotice withdraws the release notice. A missing runtime directory has none.
func RemoveNotice(path string) error {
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
