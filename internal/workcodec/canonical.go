// Package workcodec is the single canonical protobuf codec for signed agent work.
package workcodec

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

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
	if err := decodeInto(data, candidate); err != nil {
		return err
	}
	proto.Reset(dst)
	proto.Merge(dst, candidate)
	return nil
}

// decodeInto leaves message partly decoded on failure, so callers pass a new message they drop on error.
func decodeInto(data []byte, message proto.Message) error {
	if err := proto.Unmarshal(data, message); err != nil {
		return ErrNonCanonical
	}
	canonical, err := appendMessage(make([]byte, 0, min(len(data), maxPresize)), message.ProtoReflect())
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, data) {
		return ErrNonCanonical
	}
	return nil
}

// maxPresize bounds what Canonical and decodeInto reserve for the encoding before validation, which can reject a
// message at its first field.
const maxPresize = 16 << 10

func Canonical(message proto.Message) ([]byte, error) {
	if message == nil {
		return nil, ErrNonCanonical
	}
	var dst []byte
	if size := proto.Size(message); size > 0 && size <= maxPresize {
		dst = make([]byte, 0, size)
	}
	return appendMessage(dst, message.ProtoReflect())
}

func appendMessage(dst []byte, message protoreflect.Message) ([]byte, error) {
	if err := validateMessage(message); err != nil {
		return nil, err
	}
	for _, field := range fieldsByNumber(message.Descriptor()) {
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

var fieldOrder sync.Map

func fieldsByNumber(descriptor protoreflect.MessageDescriptor) []protoreflect.FieldDescriptor {
	if cached, ok := fieldOrder.Load(descriptor); ok {
		return cached.([]protoreflect.FieldDescriptor)
	}
	fields := descriptor.Fields()
	ordered := make([]protoreflect.FieldDescriptor, fields.Len())
	for i := range ordered {
		ordered[i] = fields.Get(i)
	}
	slices.SortFunc(ordered, func(a, b protoreflect.FieldDescriptor) int {
		return int(a.Number() - b.Number())
	})
	cached, _ := fieldOrder.LoadOrStore(descriptor, ordered)
	return cached.([]protoreflect.FieldDescriptor)
}

// appendLength fills the byte reserved at start-1 with the varint length of dst[start:].
func appendLength(dst []byte, start int) []byte {
	size := uint64(len(dst[start:]))
	if extra := protowire.SizeVarint(size) - 1; extra > 0 {
		dst = append(dst, make([]byte, extra)...)
		copy(dst[start+extra:], dst[start:len(dst)-extra])
	}
	protowire.AppendVarint(dst[:start-1], size)
	return dst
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
		dst = append(protowire.AppendTag(dst, number, protowire.BytesType), 0)
		start := len(dst)
		var err error
		if dst, err = appendMessage(dst, value.Message()); err != nil {
			return nil, err
		}
		return appendLength(dst, start), nil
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
		return signedVarint(value.Int()), true
	case protoreflect.Sint32Kind, protoreflect.Sint64Kind:
		return protowire.EncodeZigZag(value.Int()), true
	case protoreflect.EnumKind:
		n := value.Enum()
		if n <= 0 || field.Enum().Values().ByNumber(n) == nil {
			return 0, false
		}
		return uint64(n), true
	case protoreflect.Sfixed32Kind, protoreflect.Fixed32Kind, protoreflect.FloatKind,
		protoreflect.Sfixed64Kind, protoreflect.Fixed64Kind, protoreflect.DoubleKind,
		protoreflect.StringKind, protoreflect.BytesKind, protoreflect.MessageKind, protoreflect.GroupKind:
		return 0, false
	default:
		return 0, false
	}
}

// Signed int32/int64 use two's complement protobuf varints.
func signedVarint(value int64) uint64 {
	const signBit = 1 << 63
	lowBits := uint64(value & (signBit - 1))
	if value < 0 {
		return lowBits | signBit
	}
	return lowBits
}

func canonicalID(field protoreflect.FieldDescriptor, value string) bool {
	if field.FullName() == "codename.agent.v1.DockerServingRevision.instance_id" {
		if len(value) != 64 {
			return false
		}
		for _, digit := range value {
			if !strings.ContainsRune("0123456789abcdef", digit) {
				return false
			}
		}
		return true
	}
	name := string(field.Name())
	if name == "key_id" || name == "repository_id" {
		return true
	}
	if field.FullName() == "codename.agent.v1.DeliverSecret.destination_ref" {
		if strings.HasPrefix(value, "pull:") {
			_, _, err := ParsePullDestination(value)
			return err == nil
		}
		if artifact, ok := strings.CutPrefix(value, "build:"); ok {
			id, err := work.ParseID(artifact)
			return err == nil && id != (work.ID{})
		}
	}
	if !strings.HasSuffix(name, "_id") && name != "journal_instance" && name != "spool_epoch" && name != "destination_ref" && field.FullName() != "codename.agent.v1.WorkReceipt.resource_ids" {
		return true
	}
	_, err := work.ParseID(value)
	return err == nil
}
