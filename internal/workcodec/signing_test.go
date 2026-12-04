package workcodec

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// The envelope input is bound by input_digest, covered by the contract vectors.
var expectedUnsignedFields = map[protoreflect.FullName][]string{
	"codename.agent.v1.SignedEnvelope":     {"signature", "input"},
	"codename.agent.v1.HelloResult":        {"checkpoint_proof.signature"},
	"codename.agent.v1.SessionLease":       {"signature"},
	"codename.agent.v1.DataStreamGrant":    {"grant"},
	"codename.agent.v1.ReceiptAck":         {"signature"},
	"codename.agent.v1.TrustTransition":    {"signature"},
	"codename.agent.v1.CertificateRenewal": {"report_proof.signature"},
	"codename.agent.v1.EnrollmentPoll":     {"proof"},
	"codename.agent.v1.WorkReceipt":        {"report_proof.signature"},
	"codename.agent.v1.Observation":        {"report_proof.signature"},
	"codename.agent.v1.JournalProof":       {"report_proof.signature"},
	"codename.agent.v1.Heartbeat":          {"report_proof.signature"},
	"codename.agent.v1.LogBatch":           {"report_proof.signature"},
	"codename.agent.v1.LogGap":             {"report_proof.signature"},
	"codename.agent.v1.ScheduleLease":      {"signature"},
}

func TestSigningBindsSchema(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for name, projection := range signingProjections {
		t.Run(string(name), func(t *testing.T) {
			exclusions := expectedUnsignedFields[name]
			if !slices.Equal(projection.clear, exclusions) {
				t.Errorf("unsigned fields = %v, want %v", projection.clear, exclusions)
			}
			typ, err := protoregistry.GlobalTypes.FindMessageByName(name)
			if err != nil {
				t.Fatal(err)
			}
			checkSigningFields(t, typ, typ.Descriptor(), nil, exclusions, key)
		})
	}
	for name := range expectedUnsignedFields {
		if _, ok := signingProjections[name]; !ok {
			t.Errorf("missing signing projection for %s", name)
		}
	}
}

type signingPath []protoreflect.FieldDescriptor

func (path signingPath) target(message protoreflect.Message) protoreflect.Message {
	for _, field := range path {
		if field.IsList() {
			list := message.Mutable(field).List()
			if list.Len() == 0 {
				list.Append(list.NewElement())
			}
			message = list.Get(0).Message()
		} else {
			message = message.Mutable(field).Message()
		}
	}
	return message
}

func checkSigningFields(t *testing.T, typ protoreflect.MessageType, desc protoreflect.MessageDescriptor,
	parent signingPath, exclusions []string, key ed25519.PrivateKey,
) {
	t.Helper()
	fields := desc.Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		path := append(slices.Clone(parent), field)
		names := make([]string, len(path))
		for j, part := range path {
			names[j] = string(part.Name())
		}
		name := strings.Join(names, ".")
		excluded := slices.Contains(exclusions, name)
		t.Run(name, func(t *testing.T) {
			checkSigningField(t, typ, parent, field, excluded, key)
		})
		if field.Message() != nil && !excluded {
			checkSigningFields(t, typ, field.Message(), path, exclusions, key)
		}
	}
}

func checkSigningField(t *testing.T, typ protoreflect.MessageType, parent signingPath,
	field protoreflect.FieldDescriptor, excluded bool, key ed25519.PrivateKey,
) {
	t.Helper()
	baseline := typ.New()
	target := parent.target(baseline)
	setSigningField(t, target, field, false)
	body, err := SigningInput(baseline.Interface())
	if field.FullName() == "codename.agent.v1.HelloResult.trust_transition_proof" {
		if err == nil {
			t.Fatal("removed field accepted by canonical encoder")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(key, body)
	public := key.Public().(ed25519.PublicKey)
	for _, remove := range []bool{true, false} {
		mutant := proto.Clone(baseline.Interface()).ProtoReflect()
		target := parent.target(mutant)
		target.Clear(field)
		if !remove {
			setSigningField(t, target, field, true)
		}
		changed, err := SigningInput(mutant.Interface())
		verified := err == nil && ed25519.Verify(public, changed, signature)
		if verified != excluded {
			t.Errorf("remove=%v: signature verified=%v, want %v (encoding error %v)", remove, verified, excluded, err)
		}
	}
}

func setSigningField(t *testing.T, message protoreflect.Message, field protoreflect.FieldDescriptor, changed bool) {
	t.Helper()
	value := message.NewField(field)
	if field.IsList() {
		list := value.List()
		list.Append(signingValue(t, field, list.NewElement(), changed))
	} else {
		value = signingValue(t, field, value, changed)
	}
	message.Set(field, value)
}

func signingValue(t *testing.T, field protoreflect.FieldDescriptor, empty protoreflect.Value, changed bool) protoreflect.Value {
	t.Helper()
	n := 1
	if changed {
		n = 2
	}
	switch field.Kind() {
	case protoreflect.MessageKind:
		return signingMessageValue(t, field, empty, changed, n-1)
	case protoreflect.StringKind:
		if field.FullName() == "codename.agent.v1.DockerServingRevision.instance_id" {
			return protoreflect.ValueOfString(strings.Repeat(string(rune('a'+n)), 64))
		}
		if field.FullName() == "codename.agent.v1.RouteAddressEvidence.public_ips" {
			return protoreflect.ValueOfString("192.0.2." + string(rune('0'+n)))
		}
		return protoreflect.ValueOfString("00000000-0000-4000-8000-00000000000" + string(rune('0'+n)))
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes(bytes.Repeat([]byte{byte(n)}, 32))
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(!changed)
	case protoreflect.Uint32Kind:
		return protoreflect.ValueOfUint32(uint32(n))
	case protoreflect.Uint64Kind:
		return protoreflect.ValueOfUint64(uint64(n))
	case protoreflect.Int32Kind, protoreflect.Sint32Kind:
		return protoreflect.ValueOfInt32(int32(n))
	case protoreflect.Int64Kind, protoreflect.Sint64Kind:
		return protoreflect.ValueOfInt64(int64(n))
	case protoreflect.EnumKind:
		for i := range field.Enum().Values().Len() {
			if number := field.Enum().Values().Get(i).Number(); number > 0 {
				n--
				if n == 0 {
					return protoreflect.ValueOfEnum(number)
				}
			}
		}
		return protoreflect.ValueOfEnum(0)
	case protoreflect.Sfixed32Kind, protoreflect.Fixed32Kind, protoreflect.FloatKind,
		protoreflect.Sfixed64Kind, protoreflect.Fixed64Kind, protoreflect.DoubleKind, protoreflect.GroupKind:
		t.Fatalf("%s: unsupported signing field kind %s", field.FullName(), field.Kind())
	}
	return empty
}

func signingMessageValue(t *testing.T, field protoreflect.FieldDescriptor, value protoreflect.Value, changed bool, variant int) protoreflect.Value {
	t.Helper()
	message := field.Message()
	fields := message.Fields()
	if message.FullName() == "codename.agent.v1.WorkInput" {
		setSigningField(t, value.Message(), message.Oneofs().ByName("action").Fields().Get(variant), false)
	} else if changed {
		if fields.Len() == 0 {
			t.Fatalf("%s: no field available to change", field.FullName())
		}
		setSigningField(t, value.Message(), fields.Get(0), false)
	}
	return value
}

func TestHeartbeatRenewalFieldPreservesLegacySigningInput(t *testing.T) {
	const domain = "codename.agent.v1/heartbeat/1\x00"
	const session = "00000000-0000-4000-8000-000000000001"
	want := append([]byte(domain), 0x0a, byte(len(session)))
	want = append(want, session...)
	want = append(want, 0x10, 0x01, 0x30, 0x01)
	for _, signature := range [][]byte{nil, {}} {
		heartbeat := &Heartbeat{SessionId: session, Sequence: 1, Writable: true, RenewalLeaseSignature: signature}
		if got, err := SigningInput(heartbeat); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("legacy heartbeat signing input = %x, error %v", got, err)
		}
	}
	heartbeat := &Heartbeat{SessionId: session, Sequence: 1, Writable: true, RenewalLeaseSignature: bytes.Repeat([]byte{1}, 64)}
	if got, err := SigningInput(heartbeat); err != nil || bytes.Equal(got, want) {
		t.Fatal("renewal confirmation was not bound into heartbeat signing input")
	}
}
