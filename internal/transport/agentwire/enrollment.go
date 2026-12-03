package agentwire

import (
	"context"
	"crypto/x509"
	"net/http"

	"connectrpc.com/connect"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/gen/agent/v1/agentv1connect"
)

const enrollmentBytes = 64 << 10

type (
	EnrollRequest  = agentv1.EnrollRequest
	EnrollResponse = agentv1.EnrollResponse
	ReturnRequest  = agentv1.ReturnRequest
	ReturnResponse = agentv1.ReturnResponse
)

type EnrollmentIntake interface {
	Enroll(context.Context, *EnrollRequest) (*EnrollResponse, error)
	Return(context.Context, *ReturnRequest) (*ReturnResponse, error)
}

type enrollmentHandler struct{ intake EnrollmentIntake }

func (h enrollmentHandler) Enroll(ctx context.Context, request *connect.Request[EnrollRequest]) (*connect.Response[EnrollResponse], error) {
	return enrollmentResponse(h.intake.Enroll(ctx, request.Msg))
}

func (h enrollmentHandler) Return(ctx context.Context, request *connect.Request[ReturnRequest]) (*connect.Response[ReturnResponse], error) {
	return enrollmentResponse(h.intake.Return(ctx, request.Msg))
}

func enrollmentResponse[T any](response *T, err error) (*connect.Response[T], error) {
	if err != nil || response == nil {
		return nil, Denied()
	}
	return connect.NewResponse(response), nil
}

func EnrollmentHandler(intake EnrollmentIntake) (string, http.Handler) {
	var handler agentv1connect.EnrollmentServiceHandler = enrollmentHandler{intake}
	path, mux := agentv1connect.NewEnrollmentServiceHandler(handler,
		connect.WithCodec(canonicalProto{}), connect.WithReadMaxBytes(enrollmentBytes), connect.WithSendMaxBytes(enrollmentBytes))
	return path, connectProtoOnly("application/proto", mux)
}

type EnrollmentClient struct {
	http    *http.Client
	service agentv1connect.EnrollmentServiceClient
}

func NewEnrollmentClient(address string, root *x509.Certificate, fingerprint [32]byte) (*EnrollmentClient, error) {
	config, err := clientTLS(root, fingerprint)
	if err != nil {
		return nil, err
	}
	transport, err := client(address, config)
	if err != nil {
		return nil, err
	}
	return &EnrollmentClient{transport, agentv1connect.NewEnrollmentServiceClient(transport, address,
		connect.WithCodec(canonicalProto{}), connect.WithReadMaxBytes(enrollmentBytes), connect.WithSendMaxBytes(enrollmentBytes))}, nil
}

func (c *EnrollmentClient) Enroll(ctx context.Context, request *EnrollRequest) (*EnrollResponse, error) {
	response, err := c.service.Enroll(ctx, connect.NewRequest(request))
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func (c *EnrollmentClient) Return(ctx context.Context, request *ReturnRequest) (*ReturnResponse, error) {
	response, err := c.service.Return(ctx, connect.NewRequest(request))
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func (c *EnrollmentClient) CloseIdleConnections() { c.http.CloseIdleConnections() }
