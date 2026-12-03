// Package agentwire owns the Connect transport for the agent protocol.
package agentwire

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/gen/agent/v1/agentv1connect"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const frameBytes = 1 << 20

var ErrFrame = errors.New("unexpected agent frame")

type AgentReceiver interface {
	Receive() (workcodec.Message, error)
	Send(workcodec.Message) error
}

type serverStream struct {
	*connect.BidiStream[agentv1.AgentMessage, agentv1.ControlMessage]
}

type Stream interface {
	AgentReceiver
	CloseRequest() error
	CloseResponse() error
}

type clientStream struct {
	*connect.BidiStreamForClient[agentv1.AgentMessage, agentv1.ControlMessage]
}

func (s serverStream) Receive() (workcodec.Message, error) {
	frame, err := s.BidiStream.Receive()
	if err != nil {
		return nil, err
	}
	return unwrap(frame)
}

func (s clientStream) Receive() (workcodec.Message, error) {
	frame, err := s.BidiStreamForClient.Receive()
	if err != nil {
		return nil, err
	}
	return unwrap(frame)
}

func unwrap(frame workcodec.Message) (workcodec.Message, error) {
	message := frame.ProtoReflect()
	kind := message.WhichOneof(message.Descriptor().Oneofs().ByName("frame"))
	if kind == nil {
		return nil, ErrFrame
	}
	return message.Get(kind).Message().Interface(), nil
}

func (s serverStream) Send(m workcodec.Message) error {
	frame := new(agentv1.ControlMessage)
	if err := wrap(frame, m); err != nil {
		return err
	}
	return s.BidiStream.Send(frame)
}

func (s clientStream) Send(m workcodec.Message) error {
	frame := new(agentv1.AgentMessage)
	if err := wrap(frame, m); err != nil {
		return err
	}
	return s.BidiStreamForClient.Send(frame)
}

func wrap(frame, payload workcodec.Message) error {
	if payload == nil {
		return ErrFrame
	}
	message := frame.ProtoReflect()
	content := payload.ProtoReflect()
	fields := message.Descriptor().Oneofs().ByName("frame").Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if field.Message() == content.Descriptor() && content.IsValid() {
			message.Set(field, protoreflect.ValueOfMessage(content))
			return nil
		}
	}
	return ErrFrame
}

type agentHandler struct {
	agentv1connect.UnimplementedAgentServiceHandler
	connect func(context.Context, AgentReceiver) error
	data    func(context.Context, AgentReceiver) error
}

func (h agentHandler) Connect(ctx context.Context, stream *connect.BidiStream[agentv1.AgentMessage, agentv1.ControlMessage]) error {
	if h.connect == nil {
		return h.UnimplementedAgentServiceHandler.Connect(ctx, stream)
	}
	return h.connect(ctx, serverStream{stream})
}

func AgentHandler(handle func(context.Context, AgentReceiver) error) (string, http.Handler) {
	return AgentHandlerWithData(handle, nil)
}

func AgentHandlerWithData(handle, data func(context.Context, AgentReceiver) error) (string, http.Handler) {
	var handler agentv1connect.AgentServiceHandler = agentHandler{connect: handle, data: data}
	path, mux := agentv1connect.NewAgentServiceHandler(handler,
		connect.WithCodec(canonicalProto{}), connect.WithReadMaxBytes(frameBytes), connect.WithSendMaxBytes(frameBytes))
	return path, connectProtoOnly("application/connect+proto", mux)
}
