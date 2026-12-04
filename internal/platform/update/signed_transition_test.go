//go:build linux

package update_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/platform/update"
)

func TestAgentReleaseVerificationAdvisories(t *testing.T) {
	t.Run("UP-F-02/GHSA-gjqq-6r35-w3r8/v0.1 런타임", func(t *testing.T) {
		for _, fault := range []string{"", "digest", "signature", "platform"} {
			fixture := update.NewAgentAdvisoryFixture(t, fault)
			const prior = "existing agent binary"
			active, installs, health := prior, 0, 0
			upgrade := executor.AgentUpgrade{
				Open: func(ctx context.Context) (executor.AgentRelease, error) {
					return fixture.Repository.Open(ctx)
				},
				ReadActive: func() ([sha256.Size]byte, error) { return sha256.Sum256([]byte(active)), nil },
				Install: func(candidate []byte) error {
					active = string(candidate)
					installs++
					return nil
				},
				Health: func(context.Context) error { health++; return nil },
			}
			err := upgrade.Apply(t.Context(), "v1.0.0", nil)
			if fault == "" {
				if err != nil || installs != 1 || health != 1 || active != fixture.Artifact {
					t.Fatalf("verified agent %s was not activated exactly once: %v (%d installs, %d health checks)", fixture.Version, err, installs, health)
				}
				t.Logf("verified agent %s reached installation and health hooks once", fixture.Version)
				continue
			}
			want := map[string]error{"digest": &metadata.ErrLengthOrHashMismatch{}, "signature": fixture.Signature, "platform": update.ErrPolicy}[fault]
			if !errors.Is(err, want) || installs != 0 || health != 0 || active != prior {
				t.Fatalf("%s mismatch: %v, installs %d, health checks %d, active binary unchanged %t", fault, err, installs, health, active == prior)
			}
			t.Logf("%s mismatch rejected with installation and health calls 0", fault)
		}
	})
}
