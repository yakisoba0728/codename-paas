package workcodec

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"runtime"
	"slices"
	"strings"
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

func TestRouteAddressOrderAndCanonicalSpelling(t *testing.T) {
	msg := &agentv1.RouteAddressEvidence{
		PublicIps: []string{"2001:db8::20", "192.0.2.10", "2001:db8::9", "192.0.2.2"},
	}
	encoded, err := Canonical(msg)
	if err != nil {
		t.Fatal(err)
	}
	out := new(agentv1.RouteAddressEvidence)
	if err := Decode(encoded, out); err != nil {
		t.Fatal(err)
	}
	expected := []string{"192.0.2.2", "192.0.2.10", "2001:db8::9", "2001:db8::20"}
	if !slices.Equal(out.PublicIps, expected) || msg.PublicIps[0] != "2001:db8::20" {
		t.Fatalf("unexpected address order %v", out.PublicIps)
	}
	for _, ips := range [][]string{
		{"192.0.2.2", "192.0.2.2"},
		{"2001:DB8::20"},
		{"fe80::1%eth0"},
		{"::ffff:192.0.2.2"},
	} {
		if _, err := Canonical(&agentv1.RouteAddressEvidence{PublicIps: ips}); !errors.Is(err, ErrNonCanonical) {
			t.Fatalf("accepted noncanonical address set %v: %v", ips, err)
		}
	}
}

// TestReadyEdgeBackendsCanonicalSet keeps the signed edge backend list
// independent of probe order and free of repeated backends.
func TestReadyEdgeBackendsCanonicalSet(t *testing.T) {
	msg := &agentv1.ResourceObservation{ReadyEdgeBackends: []string{"10.2.0.2:33000", "10.2.0.1:33001"}}
	encoded, err := Canonical(msg)
	if err != nil {
		t.Fatal(err)
	}
	out := new(agentv1.ResourceObservation)
	if err := Decode(encoded, out); err != nil {
		t.Fatal(err)
	}
	if expected := []string{"10.2.0.1:33001", "10.2.0.2:33000"}; !slices.Equal(out.ReadyEdgeBackends, expected) || msg.ReadyEdgeBackends[0] != "10.2.0.2:33000" {
		t.Fatalf("unexpected backend order %v", out.ReadyEdgeBackends)
	}
	duplicate := &agentv1.ResourceObservation{ReadyEdgeBackends: []string{"10.2.0.1:33001", "10.2.0.1:33001"}}
	if _, err := Canonical(duplicate); !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("accepted a repeated edge backend: %v", err)
	}
}

func TestSignedProtobufVarint(t *testing.T) {
	message := &timestamppb.Timestamp{Seconds: -1}
	encoded, err := Canonical(message)
	expected := []byte{0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}
	if err != nil || !bytes.Equal(encoded, expected) {
		t.Fatalf("negative seconds: got %x, want %x: %v", encoded, expected, err)
	}
	decoded := new(timestamppb.Timestamp)
	if err := Decode(encoded, decoded); err != nil || decoded.Seconds != -1 {
		t.Fatalf("failed to preserve signed seconds: %v", err)
	}
}

func TestBackendHealthIsBoundByWorkInputDigest(t *testing.T) {
	endpoint := &agentv1.BackendEndpoint{
		Uid: "00000000-0000-4000-8000-000000000008", PrivateAddress: "10.2.0.4", Port: 8080,
		Health: &agentv1.BackendHealth{
			Kind: agentv1.ProbeKind_PROBE_KIND_HTTP, Path: "/ready", Port: 8080,
			HttpSuccessMin: 200, HttpSuccessMax: 399, IntervalMillis: 3000, TimeoutMillis: 2000,
		},
	}
	input := &agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{
		ApplyRoute: &agentv1.ApplyRoute{Backends: []*agentv1.BackendEndpoint{endpoint}},
	}}
	digest, err := InputDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	endpoint.Health.Path = "/different"
	changed, err := InputDigest(input)
	if err != nil || changed == digest {
		t.Fatalf("헬스 경로 변경이 서명 입력 digest에 반영되지 않음: %v", err)
	}
}

// The byte vector includes the key-sorted required labels in EnsureRevision settings.
func TestKubernetesRequiredNodeLabelSigningVector(t *testing.T) {
	ensure := &agentv1.EnsureRevision{
		Settings: &agentv1.WorkloadSettings{RequiredNodeLabels: []*agentv1.NodeLabel{
			{Key: "zone", Value: "one"}, {Key: "dedicated"},
		}},
	}
	message := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: ensure}}
	want := []byte{0x0a, 0x1c, 0x3a, 0x1a, 0x5a, 0x0b, 0x0a, 0x09, 'd', 'e', 'd', 'i', 'c', 'a', 't', 'e', 'd',
		0x5a, 0x0b, 0x0a, 0x04, 'z', 'o', 'n', 'e', 0x12, 0x03, 'o', 'n', 'e'}
	encoded, err := Canonical(message)
	if err != nil || !bytes.Equal(encoded, want) {
		t.Fatalf("canonical required labels = %x, want %x: %v", encoded, want, err)
	}
	digest, err := InputDigest(message)
	if err != nil || digest != sha256.Sum256(want) {
		t.Fatalf("required label input digest = %x: %v", digest, err)
	}
	ensure.Settings.RequiredNodeLabels[0].Value = "two"
	mutated, err := InputDigest(message)
	if err != nil || mutated == digest {
		t.Fatalf("changed label kept the original input digest: %v", err)
	}
	ensure.Settings.RequiredNodeLabels[1].Key = "zone"
	if _, err := InputDigest(message); !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("duplicate required label accepted: %v", err)
	}
}

func TestCanonicalNestedLengthPrefixes(t *testing.T) {
	for _, size := range []int{0, 123, 124, 16378, 16379, 2_097_145, 2_097_146} {
		message := &agentv1.LogBatch{Entries: []*agentv1.LogEntry{{Offset: 1, SafeText: strings.Repeat("x", size)}}}
		expected, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := Canonical(message)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("text %d: canonical bytes differ from the field-ordered encoding: %v", size, err)
		}
		decoded := new(agentv1.LogBatch)
		if err := Decode(actual, decoded); err != nil || !proto.Equal(decoded, message) {
			t.Fatalf("text %d: round trip failed: %v", size, err)
		}
	}
}

func TestDecodeReplacesDestination(t *testing.T) {
	message := &agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: &agentv1.ApplyRoute{
		Backends: []*agentv1.BackendEndpoint{{Uid: "00000000-0000-4000-8000-000000000008", PrivateAddress: "10.2.0.4", Port: 8080}},
	}}}
	wire, err := Canonical(message)
	if err != nil {
		t.Fatal(err)
	}
	dst := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: &agentv1.EnsureRevision{Slot: 3}}}
	if err := Decode(wire, dst); err != nil || !proto.Equal(dst, message) {
		t.Fatalf("decoded %v: %v", dst, err)
	}
	again, err := Canonical(dst)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatalf("decoded message does not re-encode to its wire bytes: %v", err)
	}
}

func TestEarlyRejectionReservesNoMessageSizedBuffer(t *testing.T) {
	message := &agentv1.SignedEnvelope{InstallationId: "invalid", Signature: make([]byte, 1<<20)}
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	perCall := func(reject func() error) uint64 {
		const calls = 8
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range calls {
			if reject() == nil {
				t.Fatal("accepted a noncanonical installation ID")
			}
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / calls
	}
	if got := perCall(func() error { _, err := Canonical(message); return err }); got > 64<<10 {
		t.Errorf("Canonical allocated %d bytes per call rejecting a 1 MiB message at its first field", got)
	}
	// Unmarshal copies the signature before validation, so only a second copy of the frame is excess.
	if got := perCall(func() error { return Decode(wire, new(agentv1.SignedEnvelope)) }); got > uint64(len(wire))+64<<10 {
		t.Errorf("Decode allocated %d bytes per call rejecting a %d-byte frame at its first field", got, len(wire))
	}
}

// proto.Size cannot see a zero-length buffer, so a rejected decode must not touch the destination at all.
func TestDecodeFailureLeavesDestinationUntouched(t *testing.T) {
	envelope := func() (proto.Message, *[]byte) {
		message := &agentv1.SignedEnvelope{Signature: make([]byte, 0, 64)}
		return message, &message.Signature
	}
	hello := func() (proto.Message, *[]byte) {
		message := &agentv1.Hello{ClientNonce: make([]byte, 0, 64)}
		return message, &message.ClientNonce
	}
	for _, test := range []struct {
		destination func() (proto.Message, *[]byte)
		wire        []byte
	}{
		{envelope, []byte{0xa2, 1, 1, 0x42, 0x0a}}, // signature, then a truncated field
		{envelope, []byte{0x40, 1, 0x30, 1}},       // role before target_kind
		{hello, []byte{0x98, 0x06, 0x01}},          // unknown field 99
		{hello, []byte{0x08, 0}},                   // protocol_version written as zero
		{hello, []byte{0x10, 1, 0x08, 1}},          // min_protocol_version before protocol_version
		{hello, []byte{0x48, 1, 0x48, 2}},          // roles not packed
		{hello, []byte{0x08, 0x81}},                // truncated varint
	} {
		dst, field := test.destination()
		buffer := *field
		if err := Decode(test.wire, dst); !errors.Is(err, ErrNonCanonical) {
			t.Fatalf("wire %x: %v", test.wire, err)
		}
		if proto.Size(dst) != 0 || cap(*field) != cap(buffer) || &(*field)[:1][0] != &buffer[:1][0] {
			t.Fatalf("wire %x: rejected decode replaced the destination's empty buffer", test.wire)
		}
	}
}
