package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const enrollmentLookup = "/v1/enrollment/lookup"

type EnrollmentLookup struct{ endpoint Endpoint }

func NewEnrollmentLookup(endpoint Endpoint) (*EnrollmentLookup, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &EnrollmentLookup{endpoint}, nil
}

func (c *EnrollmentLookup) Locate(ctx context.Context, mac ports.Digest) (ports.EnrollmentKey, error) {
	return call[ports.Digest, ports.EnrollmentKey](ctx, c.endpoint, enrollmentLookup, mac)
}

func StartEnrollmentLookup(ctx context.Context, endpoint Endpoint,
	locate func(context.Context, ports.Digest) (ports.EnrollmentKey, error)) (*Server, error) {
	if locate == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{enrollmentLookup: procedure(locate)})
}
