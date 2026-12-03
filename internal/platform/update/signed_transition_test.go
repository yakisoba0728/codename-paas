//go:build linux

package update_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/platform/update"
)

var errHealth = errors.New("fixture candidate unhealthy")

type transitionHost struct {
	file      string
	journal   upgrade.Journal
	unhealthy string
	locked    bool
	audits    []upgrade.Audit
}

func (h *transitionHost) Step(_ context.Context, action, version string) error {
	if action != "preflight" && !h.locked {
		return errors.New("stage executed without write fence")
	}
	if action == "health" && version == h.unhealthy {
		return errHealth
	}
	return nil
}

func (h *transitionHost) Activate(raw []byte) error {
	if !h.locked {
		return errors.New("binary activated without write fence")
	}
	return update.WriteFile(h.file, raw, 0755)
}

func (h *transitionHost) ActiveDigest() ([sha256.Size]byte, error) {
	raw, err := update.ReadFile(h.file, 256<<20)
	return sha256.Sum256(raw), err
}

func (h *transitionHost) Load() (upgrade.Journal, error) { return h.journal, nil }
func (h *transitionHost) Save(j upgrade.Journal) error {
	h.journal = j
	return nil
}

func (h *transitionHost) Locked(context.Context) (bool, error) { return h.locked, nil }
func (h *transitionHost) Begin(_ context.Context, event upgrade.Audit, resume bool) error {
	if resume != h.locked {
		return upgrade.ErrLocked
	}
	h.locked = true
	h.audits = append(h.audits, event)
	return nil
}

func (h *transitionHost) Finish(_ context.Context, event upgrade.Audit, locked bool) error {
	h.locked = locked
	h.audits = append(h.audits, event)
	return nil
}

func (h *transitionHost) Reject(_ context.Context, event upgrade.Audit) error {
	h.audits = append(h.audits, event)
	return nil
}

func TestUPF11SignedTransition(t *testing.T) {
	for _, unhealthy := range []bool{false, true} {
		name := "activate"
		if unhealthy {
			name = "health-failure-restores-prior"
		}
		t.Run(name, func(t *testing.T) {
			repo, publish := update.NewSignedTransitionFixture(t)
			publish(false)
			before, err := repo.Open(t.Context())
			mustTransition(t, err)
			prior := before.Latest().Version
			installed, err := before.Download(t.Context(), prior, nil)
			mustTransition(t, err)
			h := &transitionHost{file: filepath.Join(t.TempDir(), "server"), journal: upgrade.Journal{Current: prior}}
			mustTransition(t, update.WriteFile(h.file, installed, 0755))
			publish(true)
			candidate, err := repo.Open(t.Context())
			mustTransition(t, err)
			expected, outcome := candidate.Latest().Version, upgrade.Succeeded
			if unhealthy {
				h.unhealthy = expected
				expected, outcome = prior, upgrade.RolledBack
			}
			run := upgrade.Coordinator{Host: h, Fence: h, Now: time.Now}
			if err := run.Apply(t.Context(), candidate, false); (err == nil) != !unhealthy || unhealthy && !errors.Is(err, errHealth) {
				t.Fatalf("unexpected signed transition result: %v", err)
			}
			active, err := h.ActiveDigest()
			mustTransition(t, err)
			approved, err := candidate.Digest(expected)
			mustTransition(t, err)
			if active != approved || h.journal.Current != expected || h.journal.Pending != "" || h.locked ||
				len(h.audits) != 2 || h.audits[0].Action != upgrade.Started || h.audits[1].Action != outcome ||
				h.audits[0].ID != h.audits[1].ID {
				t.Fatalf("transition invariant violation: journal=%+v locked=%t audit=%+v", h.journal, h.locked, h.audits)
			}
		})
	}
}

func mustTransition(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
