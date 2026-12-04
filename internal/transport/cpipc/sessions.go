package cpipc

import (
	"context"
	"net/netip"

	"github.com/codename-dev/codename/internal/ports"
)

type SessionVerb string

const (
	AgentAuthenticate        SessionVerb = "/v1/agent/authenticate"
	AgentCheckpoint          SessionVerb = "/v1/agent/checkpoint"
	AgentConfirm             SessionVerb = "/v1/agent/confirm"
	AgentCheck               SessionVerb = "/v1/agent/check"
	AgentCheckActive         SessionVerb = "/v1/agent/check-active"
	AgentCloseSession        SessionVerb = "/v1/agent/close-session"
	AgentCheckWork           SessionVerb = "/v1/agent/check-work"
	AgentLease               SessionVerb = "/v1/agent/lease"
	AgentClusterVerification SessionVerb = "/v1/agent/cluster-verification"
	AgentClearRenewalReplay  SessionVerb = "/v1/agent/clear-renewal-replay"
	AgentAck                 SessionVerb = "/v1/agent/ack"
	AgentRotationBegin       SessionVerb = "/v1/agent/rotation/begin"
	AgentRotationFinish      SessionVerb = "/v1/agent/rotation/finish"
	AgentRenew               SessionVerb = "/v1/agent/renew"
	AgentWork                SessionVerb = "/v1/agent/work"
)

var sessionVerbs = [...]SessionVerb{
	AgentAuthenticate, AgentCheckpoint, AgentConfirm, AgentCheck, AgentCheckActive, AgentCloseSession, AgentCheckWork, AgentLease, AgentClearRenewalReplay, AgentAck, AgentRenew, AgentWork, AgentRotationBegin, AgentRotationFinish, AgentClusterVerification,
}

type AgentRequest struct {
	Org, Agent, Session ports.ID
	Fingerprint         ports.Digest
	RemoteAddress       netip.Addr
	Sequence            uint64
	Protocol            uint32
	Capabilities        []string
	Frame, Checkpoint   []byte
	JournalProof        []byte
	RenewalReplay       bool
	PreparedLease       []byte
}

func StartAgentGateway(ctx context.Context, endpoint Endpoint, handle func(context.Context, SessionVerb, AgentRequest) ([]byte, error),
	intake EnrollmentHandlers, audit func(context.Context, EnrollmentAttempt) error, quarantine QuarantineHandlers) (*Server, error) {
	if handle == nil || intake.Enroll == nil || intake.Return == nil || audit == nil || quarantine.Active == nil || quarantine.Record == nil {
		return nil, ErrConfig
	}
	handlers := agentSessionHandlers(handle)
	handlers[quarantineActive] = procedure(func(ctx context.Context, ref ports.IdentityQuarantineRef) (*ports.IdentityQuarantine, error) {
		record, active, err := quarantine.Active(ctx, ref)
		if err != nil || !active {
			return nil, err
		}
		return &record, nil
	})
	handlers[quarantineRecord] = procedure(func(ctx context.Context, record ports.IdentityQuarantine) (bool, error) {
		err := quarantine.Record(ctx, record)
		return err == nil, err
	})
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
	return callWithRequestLimit[AgentRequest, []byte](ctx, c.endpoint, string(verb), request, callDeadline, maxBody,
		verb == AgentConfirm && request.RenewalReplay)
}

type QuarantineHandlers struct {
	Active func(context.Context, ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error)
	Record func(context.Context, ports.IdentityQuarantine) error
}

const (
	quarantineActive = "/v1/agent/quarantine/active"
	quarantineRecord = "/v1/agent/quarantine/record"
)

func (c *SessionClient) ActiveQuarantine(ctx context.Context, ref ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	record, err := call[ports.IdentityQuarantineRef, *ports.IdentityQuarantine](ctx, c.endpoint, quarantineActive, ref)
	if record == nil || err != nil {
		return ports.IdentityQuarantine{}, false, err
	}
	return *record, true, nil
}

func (c *SessionClient) RecordQuarantine(ctx context.Context, record ports.IdentityQuarantine) error {
	_, err := call[ports.IdentityQuarantine, bool](ctx, c.endpoint, quarantineRecord, record)
	return err
}
