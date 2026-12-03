package contract_test

import (
	"bytes"
	"strings"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestEnvelopeDigestRejectsMissingBindings(t *testing.T) {
	vectors := loadVectors(t)
	envelope := new(agentv1.SignedEnvelope)
	if _, err := encodeVector(t, "work-envelope", vectors["work-envelope"], envelope, vectors); err != nil {
		t.Fatal(err)
	}
	for _, field := range []protoreflect.Name{
		"installation_id", "org_id", "agent_id", "target_id", "operation_id", "resource_id",
		"target_kind", "role", "scope", "signing_format", "input", "input_digest", "work_digest",
	} {
		t.Run(string(field), func(t *testing.T) {
			missing := proto.CloneOf(envelope)
			message := missing.ProtoReflect()
			descriptor := message.Descriptor().Fields().ByName(field)
			if !message.Has(descriptor) {
				t.Fatal("fixture is missing the binding field")
			}
			message.Clear(descriptor)
			if err := workcodec.CheckEnvelopeDigests(missing); err == nil {
				t.Fatal("digest validation accepted a missing binding")
			}
		})
	}
}

func checkSigningBindings(t *testing.T, message proto.Message, signed []byte) {
	t.Helper()
	checkFields(t, message.ProtoReflect(), "", func(path string, field protoreflect.FieldDescriptor) {
		copy := proto.CloneOf(message).ProtoReflect()
		target := signingTarget(copy, path)
		target.Clear(field)
		result, err := workcodec.SigningInput(copy.Interface())
		unbound := err == nil && bytes.Equal(result, signed)
		if unbound != excludedFromSignature(copy.Descriptor().Name(), path+string(field.Name())) {
			t.Errorf("binding mismatch for %s%s: %v", path, field.Name(), err)
		}
	})
}

func checkFields(t *testing.T, message protoreflect.Message, path string, check func(string, protoreflect.FieldDescriptor)) {
	t.Helper()
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		check(path, field)
		if field.Message() != nil && !field.IsList() && !field.IsMap() &&
			!excludedFromSignature(message.Descriptor().Name(), string(field.Name())) {
			checkFields(t, value.Message(), path+string(field.Name())+".", check)
		}
		return true
	})
}

func signingTarget(message protoreflect.Message, path string) protoreflect.Message {
	for name := range strings.SplitSeq(strings.TrimSuffix(path, "."), ".") {
		if name != "" {
			field := message.Descriptor().Fields().ByName(protoreflect.Name(name))
			message = message.Get(field).Message()
		}
	}
	return message
}

func excludedFromSignature(message protoreflect.Name, path string) bool {
	switch path {
	case "signature", "report_proof.signature", "checkpoint_proof.signature":
		return true
	case "input":
		return message == "SignedEnvelope"
	case "proof":
		return message == "EnrollmentPoll"
	case "grant":
		return message == "DataStreamGrant"
	default:
		return false
	}
}
