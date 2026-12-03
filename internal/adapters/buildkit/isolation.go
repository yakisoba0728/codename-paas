package buildkit

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const (
	idleFilterInterval = 5 * time.Minute
	isolationMarker    = ".isolation-held"
)

type isolationHeld string

func (e isolationHeld) Error() string           { return string(e) }
func (isolationHeld) RetryAfter() time.Duration { return idleFilterInterval }

const ErrIsolationHeld isolationHeld = "builder network isolation held"

type isolationState struct {
	reload        chan struct{}
	monitor       atomic.Bool
	missingEvents atomic.Bool
	held          bool // Serialized with Builder.slot.
}

// RunIsolationChecks serves the dedicated builder process. The caller forwards
// firewall and engine reload notifications for the builder host.
func (b *Builder) RunIsolationChecks(ctx context.Context, reloads <-chan struct{}) error {
	if reloads == nil || !b.isolation.monitor.CompareAndSwap(false, true) {
		return ErrInput
	}
	defer b.isolation.monitor.Store(false)
	b.inspectIdle(ctx, false)
	return b.monitorIsolation(ctx, reloads, idleFilterInterval)
}

func (b *Builder) monitorIsolation(ctx context.Context, reloads <-chan struct{}, interval time.Duration) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-reloads:
			if !ok {
				// Losing event coverage invalidates a running build and closes admission.
				b.isolation.missingEvents.Store(true)
				b.notifyBuild()
				b.closeAdmission(ctx)
				return ErrIsolationHeld
			}
			b.inspectIdle(ctx, true)
		case <-tick.C:
			b.inspectIdle(ctx, false)
		}
	}
}

func (b *Builder) notifyBuild() {
	select {
	case b.isolation.reload <- struct{}{}:
	default:
	}
}

func (b *Builder) closeAdmission(ctx context.Context) {
	select {
	case b.slot <- struct{}{}:
		defer func() { <-b.slot }()
		_ = b.holdIsolation(ErrIsolationHeld)
	case <-ctx.Done():
	}
}

func (b *Builder) inspectIdle(ctx context.Context, reload bool) {
	select {
	case b.slot <- struct{}{}:
		defer func() { <-b.slot }()
	default:
		if reload {
			b.notifyBuild()
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	if err := b.probeIsolation(ctx); err != nil {
		_ = b.holdIsolation(err)
		return
	}
	// A check on an independently created network is the only path that clears the hold.
	if err := b.persistIsolation(false); err != nil {
		_ = b.holdIsolation(err)
		return
	}
	b.isolation.held = false
	b.isolation.missingEvents.Store(false)
}

func (b *Builder) probeIsolation(ctx context.Context) (resultErr error) {
	ctx, stop := context.WithTimeout(ctx, commandTimeout)
	defer stop()
	stage, err := os.MkdirTemp(b.artifactDir, ".isolation-check-")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(stage)) }()
	if err := os.Mkdir(filepath.Join(stage, "docker-config"), 0o700); err != nil {
		return err
	}

	probe := buildSession{builder: b, stage: stage, name: b.prefix + strings.ToLower(rand.Text())}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		resultErr = errors.Join(resultErr, probe.removeNetwork(cleanup))
		if probe.hostFilterAttempted {
			resultErr = errors.Join(resultErr, probe.removeHostFilter(cleanup))
		}
	}()
	filters, err := probe.startNetwork(ctx)
	if err != nil {
		return err
	}
	return probe.checkFilter(ctx, filters)
}

func (b *Builder) admitBuild() error {
	if b.isolation.held || b.isolation.missingEvents.Load() {
		return ErrIsolationHeld
	}
	_, err := os.Lstat(filepath.Join(b.artifactDir, isolationMarker))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b.isolation.held = true
	return errors.Join(ErrIsolationHeld, err)
}

func (b *Builder) holdIsolation(cause error) error {
	b.isolation.held = true
	return errors.Join(ErrIsolationHeld, cause, b.persistIsolation(true))
}

func (b *Builder) persistIsolation(held bool) error {
	root, err := os.OpenRoot(b.artifactDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if held {
		f, err := root.OpenFile(isolationMarker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		switch {
		case errors.Is(err, os.ErrExist):
		case err != nil:
			return err
		default:
			if err := errors.Join(f.Sync(), f.Close()); err != nil {
				return err
			}
		}
	} else if err := root.Remove(isolationMarker); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
