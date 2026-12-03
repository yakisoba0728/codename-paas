package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

type SessionVerb string

const (
	AgentAuthenticate   SessionVerb = "/v1/agent/authenticate"
	AgentCheckpoint     SessionVerb = "/v1/agent/checkpoint"
	AgentConfirm        SessionVerb = "/v1/agent/confirm"
	AgentCheck          SessionVerb = "/v1/agent/check"
	AgentLease          SessionVerb = "/v1/agent/lease"
	AgentAck            SessionVerb = "/v1/agent/ack"
	AgentRotationBegin  SessionVerb = "/v1/agent/rotation/begin"
	AgentRotationFinish SessionVerb = "/v1/agent/rotation/finish"
	AgentRenew          SessionVerb = "/v1/agent/renew"
	AgentWork           SessionVerb = "/v1/agent/work"
)

var sessionVerbs = [...]SessionVerb{
	AgentAuthenticate, AgentCheckpoint, AgentConfirm, AgentCheck, AgentLease, AgentAck, AgentRenew, AgentWork, AgentRotationBegin, AgentRotationFinish,
}

type AgentRequest struct {
	Org, Agent, Session ports.ID
	Fingerprint         ports.Digest
	Sequence            uint64
	Protocol            uint32
	Capabilities        []string
	Frame, Checkpoint   []byte
}

func StartSessions(ctx context.Context, endpoint Endpoint, handle func(context.Context, SessionVerb, AgentRequest) ([]byte, error)) (*Server, error) {
	if handle == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, agentSessionHandlers(handle))
}

func StartAgentGateway(ctx context.Context, endpoint Endpoint, handle func(context.Context, SessionVerb, AgentRequest) ([]byte, error),
	intake EnrollmentHandlers, audit func(context.Context, EnrollmentAttempt) error) (*Server, error) {
	if handle == nil || intake.Enroll == nil || intake.Return == nil || audit == nil {
		return nil, ErrConfig
	}
	handlers := agentSessionHandlers(handle)
	handlers[enroll], handlers[rejoin] = procedure(intake.Enroll), procedure(intake.Return)
	handlers[enrollmentAudit] = procedure(func(ctx context.Context, attempt EnrollmentAttempt) (bool, error) {
		err := audit(ctx, attempt)
		return err == nil, err
	})
	return serve(ctx, endpoint, handlers)
}

func agentSessionHandlers(handle func(context.Context, SessionVerb, AgentRequest) ([]byte, error)) map[string]handler {
	handlers := make(map[string]handler, len(sessionVerbs))
	for _, verb := range sessionVerbs {
		handlers[string(verb)] = procedure(func(ctx context.Context, request AgentRequest) ([]byte, error) {
			return handle(ctx, verb, request)
		})
	}
	return handlers
}

type SessionClient struct{ endpoint Endpoint }

func NewSessionClient(endpoint Endpoint) (*SessionClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &SessionClient{endpoint}, nil
}

func (c *SessionClient) Call(ctx context.Context, verb SessionVerb, request AgentRequest) ([]byte, error) {
	return call[AgentRequest, []byte](ctx, c.endpoint, string(verb), request)
}
