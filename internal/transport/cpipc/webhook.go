package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	webhookVerifyCall = "/v1/sources/github/verify"
	webhookFrameLimit = 1500 << 10 // A 1 MiB signed body plus base64 and JSON framing.
)

type WebhookVerifier func(context.Context, ports.GitHubVerification) (bool, error)

func StartWebhookVerifier(ctx context.Context, endpoint Endpoint, verify WebhookVerifier) (*Server, error) {
	if verify == nil {
		return nil, ErrConfig
	}
	return serveWithRequestLimit(ctx, endpoint, map[string]handler{
		webhookVerifyCall: procedure(verify),
	}, webhookFrameLimit, false)
}

func NewWebhookVerifier(endpoint Endpoint) (WebhookVerifier, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, input ports.GitHubVerification) (bool, error) {
		return callWithRequestLimit[ports.GitHubVerification, bool](ctx, endpoint, webhookVerifyCall, input, callDeadline, webhookFrameLimit, false)
	}, nil
}
