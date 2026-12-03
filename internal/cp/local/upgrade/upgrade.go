//go:build linux

// Package upgrade orchestrates the installation-local CP binary transition.
package upgrade

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	Started    = "example.codename.upgrade.started"
	Succeeded  = "example.codename.upgrade.succeeded"
	RolledBack = "example.codename.upgrade.rolled_back"
	Failed     = "example.codename.upgrade.failed"

	// PublicationDelay is independent of prepublication candidate observation.
	PublicationDelay = 48 * time.Hour
)

var (
	ErrLocked        = errors.New("upgrade-failed: local recovery is required")
	ErrCompatibility = errors.New("upgrade rollback is outside the signed compatibility window")
)

type ReleaseView interface {
	Latest() update.Release
	Digest(string) ([sha256.Size]byte, error)
	Download(context.Context, string, *update.Pin) ([]byte, error)
}

type Host interface {
	Step(context.Context, string, string) error
	ActiveDigest() ([sha256.Size]byte, error)
	Activate([]byte) error
	Load() (Journal, error)
	Save(Journal) error
}

type Audit struct {
	ID                     work.ID
	Action, Version, Stage string
}

type Fence interface {
	Locked(context.Context) (bool, error)
	Begin(context.Context, Audit, bool) error
	Finish(context.Context, Audit, bool) error
	Reject(context.Context, Audit) error
}

type Journal struct {
	Current         string            `json:"current"`
	Prior           string            `json:"prior,omitempty"`
	Pending         string            `json:"pending,omitempty"`
	PriorDigest     [sha256.Size]byte `json:"priorDigest"`
	CompatibleUntil time.Time         `json:"compatibleUntil"`
}

type Coordinator struct {
	Host        Host
	Fence       Fence
	Now         func() time.Time
	AutoEnabled bool
}

func (c Coordinator) Apply(ctx context.Context, view ReleaseView, automatic bool) error {
	locked, err := c.Fence.Locked(ctx)
	if err != nil {
		return err
	}
	journal, err := c.Host.Load()
	if err != nil {
		return err
	}
	if locked || journal.Pending != "" {
		return ErrLocked
	}
	latest := view.Latest()
	if automatic && (!c.AutoEnabled || c.Now().Before(latest.PublishedAt.Add(PublicationDelay))) {
		return nil
	}
	active, err := c.Host.ActiveDigest()
	if err != nil {
		return err
	}
	switch update.CompareVersion(latest.Version, journal.Current) {
	case -1:
		return update.ErrPolicy
	case 0:
		current, err := view.Digest(journal.Current)
		if err != nil || current != active {
			return errors.Join(update.ErrPolicy, err)
		}
		return nil
	}
	candidate, err := view.Download(ctx, latest.Version, nil)
	if err != nil {
		return c.Reject(ctx, latest.Version, "verification", err)
	}
	if err := c.Host.Step(ctx, "preflight", latest.Version); err != nil {
		return c.Reject(ctx, latest.Version, "preflight", fmt.Errorf("preflight: %w", err))
	}
	return c.transition(ctx, view, journal, latest, candidate, active)
}

func (c Coordinator) transition(ctx context.Context, view ReleaseView, previous Journal, latest update.Release, candidate []byte, active [sha256.Size]byte) error {
	pending := Journal{Current: previous.Current, Prior: previous.Current, Pending: latest.Version, PriorDigest: active, CompatibleUntil: latest.CompatibleUntil}
	if err := c.Host.Save(pending); err != nil {
		return err
	}
	attempt, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	event := Audit{ID: attempt, Action: Started, Version: latest.Version, Stage: "backup"}
	if err := c.Fence.Begin(ctx, event, false); err != nil {
		// The commit outcome may be unknown. The pending record requires local reconciliation.
		return err
	}
	if err := c.Host.Step(ctx, "backup", latest.Version); err != nil {
		return c.finalize(ctx, event, Failed, "backup", false, previous, err)
	}
	if _, err := view.Digest(latest.Version); err != nil {
		return c.finalize(ctx, event, Failed, "verification", false, previous, err)
	}
	if err := c.Host.Step(ctx, "expand", latest.Version); err != nil {
		return c.finalize(ctx, event, Failed, "expand", true, pending, err)
	}
	if _, err := view.Digest(latest.Version); err != nil {
		return c.finalize(ctx, event, Failed, "verification", true, pending, err)
	}
	step, err := c.switchBinary(ctx, candidate, latest.Version)
	if err != nil {
		return c.rollbackFailure(ctx, view, event, pending, step, err)
	}
	next := Journal{Current: latest.Version, Prior: previous.Current, PriorDigest: active, CompatibleUntil: latest.CompatibleUntil}
	return c.finalize(ctx, event, Succeeded, "health", false, next, nil)
}

func (c Coordinator) switchBinary(ctx context.Context, binary []byte, version string) (string, error) {
	if err := c.Host.Activate(binary); err != nil {
		return "activate", err
	}
	return "health", c.Host.Step(ctx, "health", version)
}

func (c Coordinator) rollbackFailure(ctx context.Context, view ReleaseView, audit Audit, j Journal, phase string, cause error) error {
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	binary, rollbackErr := c.rollbackCandidate(recovery, view, j)
	if rollbackErr == nil {
		_, rollbackErr = c.switchBinary(recovery, binary, j.Prior)
	}
	if rollbackErr != nil {
		return c.finalize(recovery, audit, Failed, phase, true, j, errors.Join(cause, rollbackErr))
	}
	return c.finalize(recovery, audit, RolledBack, phase, false, Journal{Current: j.Prior}, cause)
}

func (c Coordinator) rollbackCandidate(ctx context.Context, view ReleaseView, j Journal) ([]byte, error) {
	if j.Prior == "" || !c.Now().Before(j.CompatibleUntil) {
		return nil, ErrCompatibility
	}
	digest, err := view.Digest(j.Prior)
	if err != nil || digest != j.PriorDigest {
		return nil, errors.Join(update.ErrPolicy, err)
	}
	binary, err := view.Download(ctx, j.Prior, nil)
	if err != nil {
		return nil, err
	}
	if !c.Now().Before(j.CompatibleUntil) {
		return nil, ErrCompatibility
	}
	if _, err := view.Digest(j.Prior); err != nil {
		return nil, err
	}
	return binary, nil
}

func (c Coordinator) Revert(ctx context.Context, view ReleaseView) error {
	journal, err := c.Host.Load()
	if err != nil {
		return err
	}
	locked, err := c.Fence.Locked(ctx)
	if err != nil {
		return err
	}
	binary, err := c.rollbackCandidate(ctx, view, journal)
	if err != nil {
		return c.Reject(ctx, journal.Prior, "revert-verification", err)
	}
	attempt, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	event := Audit{ID: attempt, Action: Started, Version: journal.Prior, Stage: "revert"}
	if err := c.Fence.Begin(ctx, event, locked); err != nil {
		return err
	}
	if _, err := c.switchBinary(ctx, binary, journal.Prior); err != nil {
		return c.finalize(ctx, event, Failed, "revert", true, journal, err)
	}
	return c.finalize(ctx, event, RolledBack, "revert", false, Journal{Current: journal.Prior}, nil)
}

func (c Coordinator) finalize(ctx context.Context, audit Audit, action, stage string, lock bool, state Journal, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	audit.Action, audit.Stage = action, stage
	if err := c.Fence.Finish(ctx, audit, lock); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, c.Host.Save(state))
}

func (c Coordinator) Reject(ctx context.Context, version, stage string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	attempt, err := (id.Random{}).New()
	if err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, c.Fence.Reject(ctx, Audit{ID: attempt, Action: Failed, Version: version, Stage: stage}))
}
