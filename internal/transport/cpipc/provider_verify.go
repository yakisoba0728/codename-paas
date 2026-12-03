package cpipc

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const verifyProvider = "/v1/provider-account/verify"

type ProviderCheck func(context.Context, ports.ID, ports.ProviderAccountRef) (ports.ScopeReport, error)

type providerCheckRequest struct {
	Organization ports.ID
	Account      ports.ProviderAccountRef
}

func ProviderCheckClient(endpoint Endpoint) (ProviderCheck, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, org ports.ID, account ports.ProviderAccountRef) (ports.ScopeReport, error) {
		report, err := call[providerCheckRequest, ports.ScopeReport](ctx, endpoint, verifyProvider, providerCheckRequest{Organization: org, Account: account})
		if errors.Is(err, ErrDenied) {
			return report, errcode.PROVIDER001
		}
		if err != nil {
			return report, errcode.PROVIDER002
		}
		return report, nil
	}, nil
}
