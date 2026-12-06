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
	EnrollRequest              = agentv1.EnrollRequest
	EnrollResponse             = agentv1.EnrollResponse
	EnrollmentChallengeRequest = agentv1.EnrollmentChallengeRequest
	EnrollmentRequest          = agentv1.EnrollmentRequest
	EnrollRequestChallenge     = agentv1.EnrollRequest_SealingKeyBegin
	EnrollRequestEnrollment    = agentv1.EnrollRequest_Enrollment
	EnrollRequestPoll          = agentv1.EnrollRequest_Poll
	ReturnRequest              = agentv1.ReturnRequest
	ReturnResponse             = agentv1.ReturnResponse
	ReturnIdentity             = agentv1.ReturnIdentity
	ReturnProof                = agentv1.ReturnProof
	ReturnChallenge            = agentv1.ReturnChallenge
	ReturnRequestIdentity      = agentv1.ReturnRequest_Identity
	ReturnRequestProof         = agentv1.ReturnRequest_Proof
	ReturnResponseChallenge    = agentv1.ReturnResponse_Challenge
	ReturnResponseResult       = agentv1.ReturnResponse_Result
	EnrollmentResult           = agentv1.EnrollmentResult
	EnrollmentPoll             = agentv1.EnrollmentPoll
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

// enrollmentResponse answers an enrollment call. A failure the intake marked
// as unavailable (no decision was reached) stays unavailable, so the node
// polls again; every other failure is a refusal.
func enrollmentResponse[T any](response *T, err error) (*connect.Response[T], error) {
	if err != nil && IsUnavailable(err) {
		return nil, Unavailable()
	}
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

const (
	EnrollmentPending = agentv1.EnrollmentState_ENROLLMENT_STATE_PENDING
	EnrollmentIssued  = agentv1.EnrollmentState_ENROLLMENT_STATE_ISSUED
	EnrollmentDenied  = agentv1.EnrollmentState_ENROLLMENT_STATE_DENIED
	EnrollmentExpired = agentv1.EnrollmentState_ENROLLMENT_STATE_EXPIRED
)
