// Package workcodec is the single canonical protobuf codec for signed agent work.
package workcodec

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var ErrNonCanonical = errors.New("noncanonical agent protobuf")

// Decode accepts only canonical wire bytes and preserves the destination on failure.
func Decode(data []byte, dst proto.Message) error {
	if dst == nil || !dst.ProtoReflect().IsValid() {
		return ErrNonCanonical
	}
	candidate := dst.ProtoReflect().New().Interface()
	if err := proto.Unmarshal(data, candidate); err != nil {
		return ErrNonCanonical
	}
	canonical, err := Canonical(candidate)
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, data) {
		return ErrNonCanonical
	}
	proto.Reset(dst)
	proto.Merge(dst, candidate)
	return nil
}

func Canonical(message proto.Message) ([]byte, error) {
	if message == nil {
		return nil, ErrNonCanonical
	}
	return appendMessage(nil, message.ProtoReflect())
}

func appendMessage(dst []byte, message protoreflect.Message) ([]byte, error) {
	if err := validateMessage(message); err != nil {
		return nil, err
	}
	fields := message.Descriptor().Fields()
	ordered := make([]protoreflect.FieldDescriptor, fields.Len())
	for i := range ordered {
		ordered[i] = fields.Get(i)
	}
	slices.SortFunc(ordered, func(a, b protoreflect.FieldDescriptor) int {
		return int(a.Number() - b.Number())
	})
	for _, field := range ordered {
		if field.IsMap() {
			return nil, invalidField(field)
		}
		if !message.Has(field) {
			continue
		}
		var err error
		switch {
		case deprecated(field):
			return nil, invalidField(field)
		case field.IsList():
			dst, err = appendList(dst, field, message.Get(field).List())
		default:
			dst, err = appendField(dst, field, message.Get(field), true)
		}
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func validateMessage(message protoreflect.Message) error {
	if !message.IsValid() || len(message.GetUnknown()) > 0 {
		return ErrNonCanonical
	}
	switch message.Descriptor().FullName() {
	case "google.protobuf.Timestamp":
		fields := message.Descriptor().Fields()
		seconds := message.Get(fields.ByName("seconds")).Int()
		nanos := message.Get(fields.ByName("nanos")).Int()
		if seconds < -62135596800 || seconds > 253402300799 || nanos < 0 || nanos >= 1e9 {
			return ErrNonCanonical
		}
	case "codename.agent.v1.WorkInput":
		if message.WhichOneof(message.Descriptor().Oneofs().ByName("action")) == nil {
			return ErrNonCanonical
		}
	default:
		if message.Descriptor().ParentFile().Package() != "codename.agent.v1" {
			return ErrNonCanonical
		}
	}
	return nil
}

func deprecated(field protoreflect.FieldDescriptor) bool {
	return field.FullName() == "codename.agent.v1.HelloResult.trust_transition_proof"
}

func invalidField(field protoreflect.FieldDescriptor) error {
	return fmt.Errorf("%w: %s", ErrNonCanonical, field.FullName())
}

func appendField(dst []byte, field protoreflect.FieldDescriptor, value protoreflect.Value, tagged bool) ([]byte, error) {
	number := protowire.Number(field.Number())
	switch {
	case field.Kind() == protoreflect.StringKind:
		s := value.String()
		if !utf8.ValidString(s) || !canonicalID(field, s) {
			return nil, invalidField(field)
		}
		return protowire.AppendString(protowire.AppendTag(dst, number, protowire.BytesType), s), nil
	case field.Kind() == protoreflect.BytesKind:
		return protowire.AppendBytes(protowire.AppendTag(dst, number, protowire.BytesType), value.Bytes()), nil
	case field.Kind() == protoreflect.MessageKind:
		data, err := appendMessage(nil, value.Message())
		if err != nil {
			return nil, err
		}
		return protowire.AppendBytes(protowire.AppendTag(dst, number, protowire.BytesType), data), nil
	default:
		wire, ok := varintValue(field, value)
		if !ok {
			return nil, invalidField(field)
		}
		if tagged {
			dst = protowire.AppendTag(dst, number, protowire.VarintType)
		}
		return protowire.AppendVarint(dst, wire), nil
	}
}

func varintValue(field protoreflect.FieldDescriptor, value protoreflect.Value) (uint64, bool) {
	switch field.Kind() {
	case protoreflect.BoolKind:
		return protowire.EncodeBool(value.Bool()), true
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind:
		return value.Uint(), true
	case protoreflect.Int32Kind, protoreflect.Int64Kind:
		return uint64(value.Int()), true
	case protoreflect.Sint32Kind, protoreflect.Sint64Kind:
		return protowire.EncodeZigZag(value.Int()), true
	case protoreflect.EnumKind:
		n := value.Enum()
		return uint64(n), n != 0 && field.Enum().Values().ByNumber(n) != nil
	case protoreflect.Sfixed32Kind, protoreflect.Fixed32Kind, protoreflect.FloatKind,
		protoreflect.Sfixed64Kind, protoreflect.Fixed64Kind, protoreflect.DoubleKind,
		protoreflect.StringKind, protoreflect.BytesKind, protoreflect.MessageKind, protoreflect.GroupKind:
		return 0, false
	default:
		return 0, false
	}
}

func canonicalID(field protoreflect.FieldDescriptor, value string) bool {
	name := string(field.Name())
	if name == "key_id" || name == "repository_id" {
		return true
	}
	if !strings.HasSuffix(name, "_id") && name != "journal_instance" && name != "spool_epoch" && name != "destination_ref" && field.FullName() != "codename.agent.v1.WorkReceipt.resource_ids" {
		return true
	}
	_, err := work.ParseID(value)
	return err == nil
}

func InputAction(input *agentv1.WorkInput) (work.ActionKind, error) {
	if input == nil {
		return 0, ErrNonCanonical
	}
	message := input.ProtoReflect()
	field := message.WhichOneof(message.Descriptor().Oneofs().ByName("action"))
	if field == nil || !message.Get(field).Message().IsValid() {
		return 0, ErrNonCanonical
	}
	switch agentv1.Action_value["ACTION_"+strings.ToUpper(string(field.Name()))] {
	case int32(agentv1.Action_ACTION_ENSURE_REVISION):
		return work.ActionEnsureRevision, nil
	case int32(agentv1.Action_ACTION_SET_REPLICAS):
		return work.ActionSetReplicas, nil
	case int32(agentv1.Action_ACTION_RETIRE_REVISION):
		return work.ActionRetireRevision, nil
	case int32(agentv1.Action_ACTION_ENSURE_VOLUME):
		return work.ActionEnsureVolume, nil
	case int32(agentv1.Action_ACTION_APPLY_ROUTE):
		return work.ActionApplyRoute, nil
	case int32(agentv1.Action_ACTION_RUN_BUILD):
		return work.ActionRunBuild, nil
	case int32(agentv1.Action_ACTION_DELIVER_SECRET):
		return work.ActionDeliverSecret, nil
	case int32(agentv1.Action_ACTION_APPLY_AGENT_UPGRADE):
		return work.ActionApplyAgentUpgrade, nil
	case int32(agentv1.Action_ACTION_ENSURE_TUNNEL_CONNECTOR):
		return work.ActionEnsureTunnelConnector, nil
	case int32(agentv1.Action_ACTION_RETIRE_TUNNEL_CONNECTOR):
		return work.ActionRetireTunnelConnector, nil
	default:
		return 0, ErrNonCanonical
	}
}
