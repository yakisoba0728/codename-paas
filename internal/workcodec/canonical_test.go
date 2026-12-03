package workcodec

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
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
