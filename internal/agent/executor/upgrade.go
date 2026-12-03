//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/codename-dev/codename/internal/platform/update"
)

type AgentRelease interface {
	Latest() update.Release
	CanRevert() bool
	Digest(string) ([sha256.Size]byte, error)
	Download(context.Context, string, *update.Pin) ([]byte, error)
}

type AgentUpgrade struct {
	Open       func(context.Context) (AgentRelease, error)
	ReadActive func() ([sha256.Size]byte, error)
	Install    func([]byte) error
	Health     func(context.Context) error
}

// Apply verifies the agent binary under the node's own release root.
func (a AgentUpgrade) Apply(ctx context.Context, current string, pin *update.Pin) error {
	if !update.ValidVersion(current) {
		return update.ErrPolicy
	}
	view, err := a.Open(ctx)
	if err != nil {
		return err
	}
	next := view.Latest()
	switch update.CompareVersion(next.Version, current) {
	case -1:
		return update.ErrPolicy
	case 1:
		if err := next.Recall(); err != nil {
			return err
		}
	}
	candidate, err := view.Download(ctx, next.Version, pin)
	if err != nil {
		return err
	}
	active, err := a.ReadActive()
	if err != nil {
		return err
	}
	if sha256.Sum256(candidate) == active {
		return a.Health(ctx)
	}
	if next.Version == current {
		return update.ErrPolicy
	}
	return a.transition(ctx, view, current, active, candidate)
}

func (a AgentUpgrade) transition(ctx context.Context, view AgentRelease, current string, active [sha256.Size]byte, binary []byte) error {
	prior, err := agentRollbackBytes(ctx, view, current, active)
	if err != nil {
		return err
	}
	if _, err := view.Digest(view.Latest().Version); err != nil {
		return err
	}
	if err := a.Install(binary); err != nil {
		return a.rollback(ctx, view, prior, err)
	}
	if err := a.Health(ctx); err != nil {
		return a.rollback(ctx, view, prior, err)
	}
	return nil
}

func (a AgentUpgrade) rollback(ctx context.Context, view AgentRelease, prior []byte, cause error) error {
	if !view.CanRevert() || len(prior) == 0 {
		return cause
	}
	if err := a.Install(prior); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, a.Health(context.WithoutCancel(ctx)))
}

func agentRollbackBytes(ctx context.Context, view AgentRelease, current string, active [sha256.Size]byte) ([]byte, error) {
	if !view.CanRevert() || update.CompareVersion(current, view.Latest().MinSafeVersion) < 0 {
		return nil, nil
	}
	prior, err := view.Digest(current)
	if err != nil {
		return nil, nil
	}
	if active != prior {
		return nil, update.ErrPolicy
	}
	return view.Download(ctx, current, nil)
}
