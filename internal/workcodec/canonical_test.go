package workcodec

import (
	"bytes"
	"errors"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRejectNoncanonicalWire(t *testing.T) {
	for _, test := range []struct {
		name string
		wire []byte
	}{
		{"unknown field", []byte{0x98, 0x06, 0x01}},
		{"duplicate scalar", []byte{0x08, 1, 0x08, 1}},
		{"overlong varint", []byte{0x08, 0x81, 0}},
		{"default value", []byte{0x08, 0}},
		{"wrong order", []byte{0x10, 1, 0x08, 1}},
		{"unknown enum", []byte{0x38, 99}},
		{"unpacked list", []byte{0x48, 1, 0x48, 2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dst := &agentv1.Hello{ProtocolVersion: 71}
			if err := Decode(test.wire, dst); !errors.Is(err, ErrNonCanonical) || dst.ProtocolVersion != 71 {
				t.Fatalf("accepted invalid wire or modified destination: %v", err)
			}
		})
	}
	if err := Decode([]byte{0x0a, 0, 0x12, 0}, new(agentv1.WorkInput)); !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("accepted conflicting oneof: %v", err)
	}
}

func TestCanonicalRejectedValues(t *testing.T) {
	for _, test := range []struct {
		name    string
		message proto.Message
	}{
		{"invalid UUID", &agentv1.Hello{AgentId: "ABC"}},
		{"invalid UTF-8", &agentv1.Hello{Capabilities: []string{"\xff"}}},
		{"invalid timestamp", &agentv1.SessionLease{IssuedAt: &timestamppb.Timestamp{Nanos: 1e9}}},
		{"duplicate set key", &agentv1.Observation{Resources: []*agentv1.ResourceObservation{{Slot: 1}, {Slot: 1}}}},
		{"unspecified enum", &agentv1.Hello{Roles: []agentv1.AgentRole{0}}},
		{"unknown enum", &agentv1.Hello{Roles: []agentv1.AgentRole{99}}},
		{"decreasing log offsets", &agentv1.LogBatch{Entries: []*agentv1.LogEntry{{Offset: 4}, {Offset: 3}}}},
		{"unselected work", &agentv1.WorkInput{}},
		{"missing work body", &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Canonical(test.message); !errors.Is(err, ErrNonCanonical) {
				t.Fatalf("accepted invalid message: %v", err)
			}
		})
	}
}

func TestPackedOrderingAndPresence(t *testing.T) {
	msg := &agentv1.ResourceObservation{
		LastExitCode: proto.Uint32(0),
		Conditions: []agentv1.ResourceCondition{
			agentv1.ResourceCondition_RESOURCE_CONDITION_SERVING,
			agentv1.ResourceCondition_RESOURCE_CONDITION_READY,
		},
	}
	actual, err := Canonical(msg)
	expected := []byte{0x38, 0, 0xa2, 0x01, 2, 1, 2}
	if err != nil || !bytes.Equal(actual, expected) {
		t.Fatalf("got %x, want %x: %v", actual, expected, err)
	}
	if msg.Conditions[0] != agentv1.ResourceCondition_RESOURCE_CONDITION_SERVING {
		t.Fatal("canonicalization modified the caller's message")
	}
	out := new(agentv1.ResourceObservation)
	if err := Decode(actual, out); err != nil || out.LastExitCode == nil {
		t.Fatalf("lost explicit default presence: %v", err)
	}
}
