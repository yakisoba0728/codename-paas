package buildkit

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// runManagedChecks observes subscription loss even while a filter check is blocked.
func (b *Builder) runManagedChecks(ctx context.Context, reloads <-chan struct{}) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer b.closeIdleProbe(ctx)
	events := make(chan struct{}, 1)
	b.isolation.ready.Store(false)
	b.isolation.missingEvents.Store(false)
	lost := make(chan struct{})
	go func() {
		defer close(lost)
		defer close(events)
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-reloads:
				if !ok {
					b.loseCoverage()
					return
				}
				select {
				case events <- struct{}{}:
				default:
				}
			}
		}
	}()
	b.inspectIdle(ctx, false)
	err := b.monitorIsolation(ctx, events, idleFilterInterval)
	cancel()
	<-lost
	return err
}

type isolationProbe struct {
	session buildSession
	filters networkFilters
}

// Recover removes leftover effects before the agent closes interrupted journal entries.
func (b *Builder) Recover(ctx context.Context, closeInterrupted func(context.Context) error) error {
	if !b.managed || closeInterrupted == nil {
		return ErrInput
	}
	if err := b.takeSlot(ctx); err != nil {
		return err
	}
	defer func() { <-b.slot }()
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	if err := b.cleanSessions(ctx); err != nil {
		return b.holdIsolation(err)
	}
	if err := closeInterrupted(ctx); err != nil {
		return b.holdIsolation(err)
	}
	b.isolation.recovered = true
	return nil
}

func (b *Builder) verifyIdle(ctx context.Context) error {
	if !b.managed {
		return b.probeIsolation(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	if !b.isolation.recovered {
		if err := b.cleanSessions(ctx); err != nil {
			return err
		}
		b.isolation.recovered = true
	}
	if b.isolation.missingEvents.Load() {
		return ErrIsolationHeld
	}
	// Holds are cleared only by a new network independent of all build sessions.
	if (b.isolation.probe == nil || !b.isolation.verified) && !time.Now().Before(b.isolation.nextProbe) {
		if err := b.replaceIdleProbe(ctx); err != nil {
			b.isolation.nextProbe = time.Now().Add(filterCheckInterval)
			return err
		}
		b.isolation.nextProbe = time.Time{}
	}
	probe := b.isolation.probe
	if probe == nil || probe.filters.anchor == "" || probe.filters.host == "" {
		return ErrIsolationHeld
	}
	return probe.session.checkFilter(ctx, probe.filters)
}

func (b *Builder) replaceIdleProbe(ctx context.Context) error {
	// A failing probe can itself generate Docker and netfilter events. Pace
	// recreation while continuing to verify any complete filter snapshots.
	if err := b.removeIdleProbe(ctx); err != nil {
		return err
	}
	return b.startIdleProbe(ctx)
}

func (b *Builder) startIdleProbe(ctx context.Context) error {
	stage, err := os.MkdirTemp(b.artifactDir, ".isolation-check-")
	if err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(stage, "docker-config"), 0o700); err != nil {
		return errors.Join(err, os.Remove(stage))
	}
	name := b.prefix + strings.ToLower(rand.Text())
	p := &isolationProbe{session: buildSession{builder: b, stage: stage, name: name}}
	b.isolation.probe = p
	p.filters, err = p.session.startNetwork(ctx)
	return err
}

func (b *Builder) removeIdleProbe(ctx context.Context) error {
	p := b.isolation.probe
	if p == nil {
		return nil
	}
	err := p.session.removeNetwork(ctx)
	if p.session.hostFilterAttempted {
		err = errors.Join(err, p.session.removeHostFilter(ctx))
	}
	if err == nil {
		b.isolation.probe = nil
		return os.RemoveAll(p.session.stage)
	}
	return err
}

func (b *Builder) closeIdleProbe(ctx context.Context) {
	lostCoverage := b.isolation.missingEvents.Swap(true)
	b.isolation.ready.Store(false)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	defer cancel()
	select {
	case b.slot <- struct{}{}:
		defer func() { <-b.slot }()
		b.isolation.verified = false
		if lostCoverage {
			_ = b.holdIsolation(ErrIsolationHeld)
		}
		_ = b.removeIdleProbe(ctx)
	case <-ctx.Done():
	}
}

const subscriptionRetry = time.Second

// ServeIsolation supplies the host subscriptions to the checks and reconnects
// after a failed stream. The caller owns the lifetime of the builder agent.
func (b *Builder) ServeIsolation(ctx context.Context, report func(error)) error {
	for ctx.Err() == nil {
		err := b.serveSubscription(ctx)
		if ctx.Err() != nil {
			break
		}
		report(err)
		timer := time.NewTimer(subscriptionRetry)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return nil
}
