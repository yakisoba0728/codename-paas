package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	commitLogs    = "/v1/logs/commit"
	pullLogGrants = "/v1/logs/grants"
	signLogGrant  = "/v1/logs/sign"
)

type LogRequest struct {
	Installation, Organization ports.ID
	Session                    ports.AgentSessionRef
	Epoch                      ports.ID
	Grant, Frame               []byte
	Gap                        bool
}

type LogHandler func(context.Context, LogRequest) (uint64, error)

type LogGrantPull func(context.Context, ports.LogSession) ([][]byte, error)
type LogGrantSigner func(context.Context, ports.LogGrantSigning) ([]byte, error)

func StartLogIntake(ctx context.Context, endpoint Endpoint, commit LogHandler) (*Server, error) {
	return StartLogIntakeWithGrants(ctx, endpoint, commit, nil)
}

func StartLogIntakeWithGrants(ctx context.Context, endpoint Endpoint, commit LogHandler, grants LogGrantPull) (*Server, error) {
	if commit == nil {
		return nil, ErrConfig
	}
	handlers := map[string]handler{commitLogs: procedure(commit)}
	if grants != nil {
		handlers[pullLogGrants] = procedure(grants)
	}
	return serve(ctx, endpoint, handlers)
}

func NewLogClient(endpoint Endpoint) (LogHandler, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, request LogRequest) (uint64, error) {
		return call[LogRequest, uint64](ctx, endpoint, commitLogs, request)
	}, nil
}

func NewLogGrantPull(endpoint Endpoint) (LogGrantPull, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, request ports.LogSession) ([][]byte, error) {
		return call[ports.LogSession, [][]byte](ctx, endpoint, pullLogGrants, request)
	}, nil
}

func NewLogGrantSigner(endpoint Endpoint) (LogGrantSigner, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, request ports.LogGrantSigning) ([]byte, error) {
		return call[ports.LogGrantSigning, []byte](ctx, endpoint, signLogGrant, request)
	}, nil
}
