//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/update"
)

type agentReleaseFixture struct {
	reject     bool
	compatible bool
	recalled   bool
}

func (r agentReleaseFixture) Latest() update.Release {
	return update.Release{Version: "v1.1.0", MinSafeVersion: "v1.0.0", Recalled: r.recalled}
}
func (r agentReleaseFixture) CanRevert() bool { return r.compatible }
func (r agentReleaseFixture) Digest(v string) ([sha256.Size]byte, error) {
	return sha256.Sum256([]byte(v)), nil
}
func (r agentReleaseFixture) Download(_ context.Context, v string, pin *update.Pin) ([]byte, error) {
	if r.reject || (pin != nil && pin.Version != v) {
		return nil, update.ErrPolicy
	}
	return []byte(v), nil
}

func TestUPF09AgentNeverActivatesRejectedCandidate(t *testing.T) {
	run := AgentUpgrade{
		Open:    func(context.Context) (AgentRelease, error) { return agentReleaseFixture{reject: true}, nil },
		Install: func([]byte) error { t.Fatal("rejected candidate reached agent installation"); return nil },
	}
	if err := run.Apply(t.Context(), "v1.0.0", &update.Pin{Version: "v1.1.0"}); !errors.Is(err, update.ErrPolicy) {
		t.Fatalf("verification failure: %v", err)
	}
}

func TestAgentHealthFailureRestoresPreviouslyVerifiedBinary(t *testing.T) {
	active := "v1.0.0"
	failed := errors.New("candidate failed health probe")
	run := AgentUpgrade{
		Open:       func(context.Context) (AgentRelease, error) { return agentReleaseFixture{compatible: true}, nil },
		ReadActive: func() ([sha256.Size]byte, error) { return sha256.Sum256([]byte(active)), nil },
		Install:    func(raw []byte) error { active = string(raw); return nil },
		Health: func(context.Context) error {
			if active == "v1.1.0" {
				return failed
			}
			return nil
		},
	}
	if err := run.Apply(t.Context(), active, nil); !errors.Is(err, failed) || active != "v1.0.0" {
		t.Fatalf("failure = %v, active = %v", err, active)
	}
}

// UP-F-07: the agent never installs a recalled release and keeps one that is installed.
func TestUPF07AgentSkipsRecalledRelease(t *testing.T) {
	for _, scenario := range []struct {
		current string
		want    error
	}{{"v1.0.0", update.ErrRecalled}, {"v1.1.0", nil}} {
		healthy := 0
		run := AgentUpgrade{
			Open: func(context.Context) (AgentRelease, error) {
				return agentReleaseFixture{compatible: true, recalled: true}, nil
			},
			ReadActive: func() ([sha256.Size]byte, error) { return sha256.Sum256([]byte(scenario.current)), nil },
			Install:    func([]byte) error { t.Fatal("recalled release reached installation"); return nil },
			Health:     func(context.Context) error { healthy++; return nil },
		}
		if err := run.Apply(t.Context(), scenario.current, nil); !errors.Is(err, scenario.want) || (scenario.want == nil) != (healthy == 1) {
			t.Fatalf("current %s: %v health=%d", scenario.current, err, healthy)
		}
	}
}

func TestUPF09AgentGuards(t *testing.T) {
	failed := errors.New("candidate failed health probe")
	for _, scenario := range []struct {
		name, current, active string
		compatible            bool
		installs              []string
		want                  error
	}{
		{"downgrade", "v1.2.0", "v1.2.0", true, nil, update.ErrPolicy},
		{"same-version-other-binary", "v1.1.0", "replaced", false, nil, update.ErrPolicy},
		{"active-differs-from-signed-current", "v1.0.0", "replaced", true, nil, update.ErrPolicy},
		{"no-rollback-below-safety-floor", "v0.9.0", "v0.9.0", true, []string{"v1.1.0"}, failed},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var installs []string
			run := AgentUpgrade{
				Open: func(context.Context) (AgentRelease, error) {
					return agentReleaseFixture{compatible: scenario.compatible}, nil
				},
				ReadActive: func() ([sha256.Size]byte, error) { return sha256.Sum256([]byte(scenario.active)), nil },
				Install:    func(raw []byte) error { installs = append(installs, string(raw)); return nil },
				Health:     func(context.Context) error { return failed },
			}
			if err := run.Apply(t.Context(), scenario.current, nil); !errors.Is(err, scenario.want) || !slices.Equal(installs, scenario.installs) {
				t.Fatalf("apply = %v, installs = %v", err, installs)
			}
		})
	}
}
