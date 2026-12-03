//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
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
	binary, journal, initial string
	hook                     execargv.ApprovedExecutable
	restart                  execargv.ApprovedExecutable
}

var serverUnits = []string{"restart", "codename-server@api.service", "codename-server@gateway.service", "codename-server@worker.service", "codename-server@signer.service"}

func NewSystemHost(cfg Config) (SystemHost, error) {
	hook, err := execargv.Approve(execargv.Policy{
		Path: cfg.Hook, Directory: "/", Timeout: 30 * time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool {
			return len(args) == 2 && update.ValidVersion(args[1]) && slices.Contains([]string{"preflight", "backup", "expand", "health"}, args[0])
		},
	})
	if err != nil {
		return SystemHost{}, err
	}
	restart, err := execargv.Approve(execargv.Policy{
		Path: "/usr/bin/systemctl", Directory: "/", Timeout: time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool { return slices.Equal(args, serverUnits) },
	})
	if err != nil {
		return SystemHost{}, err
	}
	return SystemHost{
		binary: "/usr/local/bin/codename-server", journal: filepath.Join(StatePath, "transition.json"),
		initial: cfg.InstalledVersion, hook: hook, restart: restart,
	}, nil
}

func (h SystemHost) Step(ctx context.Context, step, version string) error {
	if step == "health" {
		if _, err := h.restart.Run(ctx, nil, serverUnits...); err != nil {
			return err
		}
	}
	_, err := h.hook.Run(ctx, nil, step, version)
	return err
}

func (h SystemHost) ActiveDigest() ([sha256.Size]byte, error) {
	current, err := update.ReadFile(h.binary, 256<<20)
	return sha256.Sum256(current), err
}

func (h SystemHost) Activate(binary []byte) error {
	return update.WriteFile(h.binary, binary, 0755)
}

func (h SystemHost) Load() (Journal, error) {
	raw, err := update.ReadFile(h.journal, 4096)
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

func WriteNotice(view *update.View) error {
	latest := view.Latest()
	raw, err := json.Marshal(Notice{latest.Version, latest.MinSafeVersion, view.ExpiresAt()})
	if err != nil {
		return err
	}
	return update.WriteFile(NoticePath, raw, 0644)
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
