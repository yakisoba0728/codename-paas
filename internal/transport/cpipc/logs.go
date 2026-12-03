package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const commitLogs = "/v1/logs/commit"

type LogRequest struct {
	Installation, Organization ports.ID
	Session                    ports.AgentSessionRef
	Epoch                      ports.ID
	Grant, Frame               []byte
	Gap                        bool
}

type LogHandler func(context.Context, LogRequest) (uint64, error)

func StartLogIntake(ctx context.Context, endpoint Endpoint, commit LogHandler) (*Server, error) {
	if commit == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{commitLogs: procedure(commit)})
}

func NewLogClient(endpoint Endpoint) (LogHandler, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, request LogRequest) (uint64, error) {
		return call[LogRequest, uint64](ctx, endpoint, commitLogs, request)
	}, nil
}
