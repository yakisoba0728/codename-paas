package agentwire

import (
	"context"
	"time"

	"connectrpc.com/connect"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type (
	DataStreamGrant = agentv1.DataStreamGrant
	DataStreamHello = agentv1.DataStreamHello
	SpoolCursor     = agentv1.SpoolCursor
	LogAck          = agentv1.LogAck
	LogBatch        = agentv1.LogBatch
	LogEntry        = agentv1.LogEntry
	LogGap          = agentv1.LogGap
	LogStreamKind   = agentv1.LogStreamKind
	LogGapReason    = agentv1.LogGapReason
)

const (
	MaxLogGrantFrames  = 64
	LogKindUnspecified = agentv1.LogStreamKind_LOG_STREAM_KIND_UNSPECIFIED
	LogGapUnspecified  = agentv1.LogGapReason_LOG_GAP_REASON_UNSPECIFIED
	LogRuntime         = agentv1.LogStreamKind_LOG_STREAM_KIND_RUNTIME
	LogBuild           = agentv1.LogStreamKind_LOG_STREAM_KIND_BUILD
	LogCapacity        = agentv1.LogGapReason_LOG_GAP_REASON_SPOOL_LIMIT
	LogRetention       = agentv1.LogGapReason_LOG_GAP_REASON_RETENTION
	LogStorage         = agentv1.LogGapReason_LOG_GAP_REASON_STORAGE_FAILURE
)

type dataServer struct {
	*connect.BidiStream[agentv1.AgentDataMessage, agentv1.ControlDataMessage]
}

func (s dataServer) Receive() (Message, error) {
	frame, err := s.BidiStream.Receive()
	if err != nil {
		return nil, err
	}
	return unwrap(frame)
}

func (s dataServer) Send(message Message) error {
	frame := new(agentv1.ControlDataMessage)
	if err := wrap(frame, message); err != nil {
		return err
	}
	return s.BidiStream.Send(frame)
}

type dataClient struct {
	*connect.BidiStreamForClient[agentv1.AgentDataMessage, agentv1.ControlDataMessage]
}

func (s dataClient) Receive() (Message, error) {
	frame, err := s.BidiStreamForClient.Receive()
	if err != nil {
		return nil, err
	}
	return unwrap(frame)
}

func (s dataClient) Send(message Message) error {
	frame := new(agentv1.AgentDataMessage)
	if err := wrap(frame, message); err != nil {
		return err
	}
	return s.BidiStreamForClient.Send(frame)
}

func (c *Client) OpenData(ctx context.Context) Stream {
	return dataClient{c.service.OpenDataStream(ctx)}
}

func (h agentHandler) OpenDataStream(ctx context.Context, stream *connect.BidiStream[agentv1.AgentDataMessage, agentv1.ControlDataMessage]) error {
	if h.data == nil {
		return h.UnimplementedAgentServiceHandler.OpenDataStream(ctx, stream)
	}
	return h.data(ctx, dataServer{stream})
}

func LogTime(at time.Time) *timestamppb.Timestamp { return timestamppb.New(at) }
