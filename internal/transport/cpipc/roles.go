package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	signStep = "/v1/steps/sign"
	enroll   = "/v1/agents/enroll"
	rejoin   = "/v1/agents/return"
)

type StepSigner interface {
	SignApprovedStep(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error)
}

func StartSigner(ctx context.Context, endpoint Endpoint, sign func(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error)) (*Server, error) {
	return StartSignerWithLogGrants(ctx, endpoint, sign, nil)
}

func StartSignerWithLogGrants(ctx context.Context, endpoint Endpoint, sign func(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error), logs LogGrantSigner) (*Server, error) {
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
	return serve(ctx, endpoint, handlers)
}

type SignerClient struct{ endpoint Endpoint }

func NewSignerClient(endpoint Endpoint) (*SignerClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &SignerClient{endpoint}, nil
}

func (s *SignerClient) SignApprovedStep(ctx context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	body, err := call[ports.ApprovedStepRef, []byte](ctx, s.endpoint, signStep, ref)
	if err == nil && len(body) == 0 {
		err = ErrUnavailable
	}
	return ports.SignedEnvelope(ports.NewWirePayload(body)), err
}

type EnrollmentHandlers struct {
	Enroll, Return func(context.Context, []byte) ([]byte, error)
}

func StartEnrollment(ctx context.Context, endpoint Endpoint, intake EnrollmentHandlers) (*Server, error) {
	if intake.Enroll == nil || intake.Return == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{enroll: procedure(intake.Enroll), rejoin: procedure(intake.Return)})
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

const gitHubHead = "/v1/sources/github/head"

func StartGitHubIntake(ctx context.Context, endpoint Endpoint, admit func(context.Context, ports.GitHubHeadObservation) (bool, error)) (*Server, error) {
	if admit == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{gitHubHead: procedure(admit)})
}

type GitHubIntakeClient struct{ endpoint Endpoint }

func NewGitHubIntakeClient(endpoint Endpoint) (*GitHubIntakeClient, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return &GitHubIntakeClient{endpoint}, nil
}

func (c *GitHubIntakeClient) Admit(ctx context.Context, observation ports.GitHubHeadObservation) error {
	_, err := call[ports.GitHubHeadObservation, bool](ctx, c.endpoint, gitHubHead, observation)
	return err
}
