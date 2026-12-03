package ports

import (
	"context"
	"time"
)

type providerSendKey struct{}

type ProviderSendCheck func(context.Context) (time.Time, error)

// WithProviderSend binds a committed approval to the provider effect's outbound calls.
func WithProviderSend(ctx context.Context, check ProviderSendCheck) context.Context {
	if check == nil {
		return ctx
	}
	return context.WithValue(ctx, providerSendKey{}, check)
}

// ProviderSendContext bounds transport setup and sending by the committed approval.
func ProviderSendContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	check, ok := ctx.Value(providerSendKey{}).(ProviderSendCheck)
	if !ok {
		return ctx, func() {}, ProviderSendBlocked{}
	}
	deadline, err := check(ctx)
	if err != nil {
		return ctx, func() {}, err
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	return bounded, cancel, nil
}

type ProviderSendBlocked struct{ PreviouslySent bool }

func (ProviderSendBlocked) Error() string             { return "provider send approval is no longer valid" }
func (ProviderSendBlocked) RetryAfter() time.Duration { return time.Second }
func (e ProviderSendBlocked) OutcomeUnknown() bool    { return e.PreviouslySent }
func (e ProviderSendBlocked) Retryable() bool         { return !e.PreviouslySent }

const MaxConnectorAttempts = 5

func ConnectorRetryDelay(attempt uint32) time.Duration {
	return 30 * time.Second << min(max(attempt, 1)-1, MaxConnectorAttempts-1)
}
