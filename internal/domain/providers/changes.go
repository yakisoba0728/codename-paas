package providers

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func DNSOwnerMarker(installation, route ports.ID) (string, error) {
	if installation == (ports.ID{}) || route == (ports.ID{}) {
		return "", errcode.REQ006
	}
	return "codename:" + installation.String()[:8] + ":" + route.String(), nil
}

type Undo func(context.Context) error

// Publish compensates in dependency order. A failed or uncertain DNS deletion
// leaves the tunnel available for reconciliation.
func Publish(ctx context.Context, configure func(context.Context) (Undo, error), bindDNS func(context.Context) (Undo, error), commit func(context.Context) error) error {
	tunnel, err := configure(ctx)
	if err != nil {
		return compensate(ctx, err, tunnel)
	}
	dns, err := bindDNS(ctx)
	if err != nil {
		if dns == nil && outcomeUnknown(err) {
			return err
		}
		return compensate(ctx, err, dns, tunnel)
	}
	if err := commit(ctx); err != nil {
		if dns == nil || outcomeUnknown(err) {
			return err
		}
		return compensate(ctx, err, dns, tunnel)
	}
	return nil
}

// Handoff revokes freshly issued material when accepting it fails.
func Handoff(ctx context.Context, accept func(context.Context) error, revoke Undo) error {
	if err := accept(ctx); err != nil {
		if outcomeUnknown(err) {
			return err
		}
		return compensate(ctx, err, revoke)
	}
	return nil
}

func outcomeUnknown(err error) bool {
	var uncertain interface{ OutcomeUnknown() bool }
	return errors.As(err, &uncertain) && uncertain.OutcomeUnknown()
}

func compensate(ctx context.Context, cause error, actions ...Undo) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	for _, undo := range actions {
		if undo != nil {
			if err := undo(cleanup); err != nil {
				return errors.Join(cause, err)
			}
		}
	}
	return cause
}

const MaxConnectorAttempts = 5

func ConnectorRetryDelay(attempt uint32) time.Duration {
	return 30 * time.Second << min(max(attempt, 1)-1, MaxConnectorAttempts-1)
}
