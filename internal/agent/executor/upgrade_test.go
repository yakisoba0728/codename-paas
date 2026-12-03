//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/update"
)

type agentReleaseFixture struct {
	reject     bool
	compatible bool
}

func (r agentReleaseFixture) Latest() update.Release {
	return update.Release{Version: "v1.1.0", MinSafeVersion: "v1.0.0"}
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
