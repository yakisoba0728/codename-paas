package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	signStep               = "/v1/steps/sign"
	signConnector          = "/v1/steps/sign-connector"
	signConnectorReconnect = "/v1/steps/sign-connector-reconnect"
	heldIdentityQuarantine = "/v1/steps/check-held-identity-quarantine"
	enroll                 = "/v1/agents/enroll"
	rejoin                 = "/v1/agents/return"
)

type StepSigner interface {
	SignApprovedStep(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error)
}

func StartSigner(ctx context.Context, endpoint Endpoint, sign func(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error)) (*Server, error) {
	return StartSignerWithLogGrants(ctx, endpoint, sign, nil)
}

func StartSignerWithLogGrants(ctx context.Context, endpoint Endpoint, sign func(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error), logs LogGrantSigner) (*Server, error) {
	return StartWorkSigner(ctx, endpoint, sign, logs, ConnectorSigning{}, nil)
}

func StartWorkSigner(ctx context.Context, endpoint Endpoint, sign func(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error),
	logs LogGrantSigner, connector ConnectorSigning, quarantine ports.IdentityQuarantineChecker) (*Server, error) {
	if sign == nil {
		return nil, ErrConfig
	}
	handlers := map[string]handler{signStep: procedure(func(ctx context.Context, ref ports.ApprovedStepRef) ([]byte, error) {
		envelope, err := sign(ctx, ref)
		return ports.WirePayload(envelope).Bytes(), err
	})}
	if logs != nil {
		handlers[signLogGrant] = procedure(logs)
	}
	if connector.Sign != nil {
		handlers[signConnector] = procedure(func(ctx context.Context, ref ports.ApprovedStepRef) ([]byte, error) {
			envelope, err := connector.Sign(ctx, ref)
			return ports.WirePayload(envelope).Bytes(), err
		})
	}
	if connector.Reconnect != nil {
		handlers[signConnectorReconnect] = procedure(connector.Reconnect)
	}
	if quarantine != nil {
		handlers[heldIdentityQuarantine] = procedure(quarantine)
	}
	return serve(ctx, endpoint, handlers)
}

type ConnectorReconnect struct {
	Organization, Group, Tunnel ports.ID
	Input                       []byte
}

type ConnectorSigning struct {
	Sign      func(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error)
	Reconnect func(context.Context, ConnectorReconnect) ([]byte, error)
}

type SignerClient struct{ endpoint Endpoint }

func NewSignerClient(endpoint Endpoint) (*SignerClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &SignerClient{endpoint}, nil
}

func (s *SignerClient) SignApprovedStep(ctx context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	return s.sign(ctx, signStep, ref)
}

func (s *SignerClient) HeldIdentityQuarantined(ctx context.Context, ref ports.IdentityQuarantineRef) (bool, error) {
	return call[ports.IdentityQuarantineRef, bool](ctx, s.endpoint, heldIdentityQuarantine, ref)
}

func (s *SignerClient) SignTunnelConnector(ctx context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	return s.sign(ctx, signConnector, ref)
}

func (s *SignerClient) SignConnectorReconnect(ctx context.Context, request ConnectorReconnect) (ports.SignedEnvelope, error) {
	body, err := call[ConnectorReconnect, []byte](ctx, s.endpoint, signConnectorReconnect, request)
	if err == nil && len(body) == 0 {
		err = ErrUnavailable
	}
	return ports.SignedEnvelope(ports.NewWirePayload(body)), err
}

func (s *SignerClient) sign(ctx context.Context, path string, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	body, err := call[ports.ApprovedStepRef, []byte](ctx, s.endpoint, path, ref)
	if err == nil && len(body) == 0 {
		err = ErrUnavailable
	}
	return ports.SignedEnvelope(ports.NewWirePayload(body)), err
}

type EnrollmentHandlers struct {
	Enroll, Return func(context.Context, []byte) ([]byte, error)
}

type EnrollmentClient struct{ endpoint Endpoint }

func NewEnrollmentClient(endpoint Endpoint) (*EnrollmentClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &EnrollmentClient{endpoint}, nil
}

func (c *EnrollmentClient) Enroll(ctx context.Context, frame []byte) ([]byte, error) {
	return call[[]byte, []byte](ctx, c.endpoint, enroll, frame)
}

func (c *EnrollmentClient) Return(ctx context.Context, frame []byte) ([]byte, error) {
	return call[[]byte, []byte](ctx, c.endpoint, rejoin, frame)
}

const enrollmentAudit = "/v1/agents/enrollment-audit"

type EnrollmentAttempt struct {
	Procedure string
	Admitted  bool
}

func (c *EnrollmentClient) Audit(ctx context.Context, attempt EnrollmentAttempt) error {
	_, err := call[EnrollmentAttempt, bool](ctx, c.endpoint, enrollmentAudit, attempt)
	return err
}

const gitHubBegin = "/v1/sources/github/begin"
const gitHubHead = "/v1/sources/github/head"

type GitHubLookupHandlers struct {
	Begin    func(context.Context, ports.GitHubLookupKey) (ports.GitHubLookupFence, error)
	Complete func(context.Context, ports.GitHubHeadObservation) (ports.GitHubLookupResult, error)
}

func (intake GitHubLookupHandlers) handlers() (map[string]handler, error) {
	if intake.Begin == nil || intake.Complete == nil {
		return nil, ErrConfig
	}
	return map[string]handler{gitHubBegin: procedure(intake.Begin), gitHubHead: procedure(intake.Complete)}, nil
}

func StartGitHubIntake(ctx context.Context, endpoint Endpoint, intake GitHubLookupHandlers) (*Server, error) {
	handlers, err := intake.handlers()
	if err != nil {
		return nil, err
	}
	return serve(ctx, endpoint, handlers)
}

type GitHubIntakeClient struct{ endpoint Endpoint }

func NewGitHubIntakeClient(endpoint Endpoint) (*GitHubIntakeClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &GitHubIntakeClient{endpoint}, nil
}

func (c *GitHubIntakeClient) Begin(ctx context.Context, key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
	return call[ports.GitHubLookupKey, ports.GitHubLookupFence](ctx, c.endpoint, gitHubBegin, key)
}

func (c *GitHubIntakeClient) Complete(ctx context.Context, observation ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
	return call[ports.GitHubHeadObservation, ports.GitHubLookupResult](ctx, c.endpoint, gitHubHead, observation)
}
