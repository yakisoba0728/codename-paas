package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/log"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const recipientCheckInterval = time.Minute

type recipientState string

const (
	recipientActive      recipientState = "active"
	recipientRetired     recipientState = "retired"
	recipientCompromised recipientState = "compromised"
	recipientMismatch    recipientState = "mismatch"
	recipientUnavailable recipientState = "worker-unavailable"
	recipientInvalid     recipientState = "recipients-invalid"
)

type recipientSnapshot struct {
	checked bool
	keys    *secrets.StorageKeyring
	states  map[ports.SecretPurpose]recipientState
}

type recipientAgreement struct {
	mu       sync.Mutex
	clock    clock.Clock
	read     func() (*secrets.StorageKeyring, error)
	worker   cpipc.SecretKeyComparer
	changed  chan struct{}
	expires  time.Time
	snapshot recipientSnapshot
}

func configuredRecipientAgreement() (*recipientAgreement, cpipc.RegistryInspector, error) {
	path := os.Getenv(recipientsFile)
	read := func() (*secrets.StorageKeyring, error) { return readPublicRecipients(path, true) }
	if _, err := read(); errors.Is(err, errSecretKeyPermissions) {
		return nil, nil, err
	}
	inspect, worker, err := configuredRegistryInspector()
	if err != nil {
		return nil, nil, err
	}
	return &recipientAgreement{clock: clock.Real{}, read: read, worker: worker, changed: make(chan struct{}, 1)}, inspect, nil
}

func (a *recipientAgreement) current(ctx context.Context, notify bool) recipientSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clock.Now().Before(a.expires) {
		return a.snapshot
	}
	a.snapshot = a.compare(ctx)
	if ctx.Err() == nil && a.snapshot.checked {
		a.expires = a.clock.Now().Add(recipientCheckInterval)
	}
	if ctx.Err() == nil && notify {
		select {
		case a.changed <- struct{}{}:
		default:
		}
	}
	return a.snapshot
}

func (a *recipientAgreement) compare(ctx context.Context) recipientSnapshot {
	keys, err := a.read()
	if err != nil {
		states := make(map[ports.SecretPurpose]recipientState, len(a.snapshot.states))
		for purpose := range a.snapshot.states {
			states[purpose] = recipientInvalid
		}
		return recipientSnapshot{states: states}
	}
	var remote map[ports.SecretPurpose]ports.SecretKeyIDs
	if a.worker != nil {
		remote, err = a.worker(ctx, keys.ActiveKeyIDs())
	}
	states := make(map[ports.SecretPurpose]recipientState)
	for purpose, id := range keys.ActiveKeyIDs() {
		states[purpose] = classifyRecipient(id, remote[purpose], err != nil || a.worker == nil)
	}
	for purpose := range remote {
		if _, ok := states[purpose]; !ok {
			states[purpose] = recipientInvalid
		}
	}
	return recipientSnapshot{checked: err == nil && a.worker != nil, keys: keys, states: states}
}

func classifyRecipient(id string, remote ports.SecretKeyIDs, unavailable bool) recipientState {
	switch {
	case unavailable:
		return recipientUnavailable
	case slices.Contains(remote.Compromised, id):
		return recipientCompromised
	case id == remote.Active:
		return recipientActive
	case slices.Contains(remote.Retired, id):
		return recipientRetired
	default:
		return recipientMismatch
	}
}

func (a *recipientAgreement) forPurpose(ctx context.Context, purpose ports.SecretPurpose) (*secrets.StorageKeyring, recipientState, error) {
	current := a.current(ctx, true)
	state := current.states[purpose]
	if state != recipientActive && state != recipientRetired {
		return nil, state, errcode.PLATFORM002
	}
	return current.keys, state, nil
}

func (a *recipientAgreement) monitor(ctx context.Context, report func(context.Context, ports.SecretPurpose, recipientState) error) {
	known := make(map[ports.SecretPurpose]recipientState)
	for ctx.Err() == nil {
		for purpose, state := range a.current(ctx, false).states {
			if known[purpose] == state {
				continue
			}
			if state == recipientActive || report(ctx, purpose, state) == nil {
				known[purpose] = state
			}
		}
		timer := a.clock.NewTimer(recipientCheckInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-a.changed:
			timer.Stop()
		case <-timer.C():
		}
	}
}

func startRecipientMonitor(ctx context.Context, agreement *recipientAgreement, backend *postgres.IdentityStore, logger *log.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		agreement.monitor(ctx, func(ctx context.Context, purpose ports.SecretPurpose, state recipientState) error {
			logger.Write(ctx, slog.LevelWarn, "secret recipient key check", log.Fields{Component: "api", Phase: string(state)})
			request, err := (id.Random{}).New()
			if err != nil {
				return err
			}
			return backend.RecordSecretKeyDiagnostic(ctx, request, purpose, string(state))
		})
	}()
	return func() {
		cancel()
		<-done
	}
}
