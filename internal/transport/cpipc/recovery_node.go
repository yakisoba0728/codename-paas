package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const recoveryNodeIssue = "/v1/recovery/nodes/issue"

type RecoveryNodeSigner func(context.Context, ports.RecoveryNodeRequest) (ports.Certificate, error)

func StartRecoveryNodeSigner(ctx context.Context, endpoint Endpoint, sign RecoveryNodeSigner) (*Server, error) {
	if sign == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{recoveryNodeIssue: procedure(sign)})
}

func NewRecoveryNodeSigner(endpoint Endpoint) (RecoveryNodeSigner, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, node ports.RecoveryNodeRequest) (ports.Certificate, error) {
		return call[ports.RecoveryNodeRequest, ports.Certificate](ctx, endpoint, recoveryNodeIssue, node)
	}, nil
}
