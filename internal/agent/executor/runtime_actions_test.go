package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

var runtimeFixtureResource = work.ID{11}

func TestSignedKubernetesRevisionBinding(t *testing.T) {
	binder, wire := clusterRevisionFixture(t)
	for _, tc := range []struct {
		name   string
		stage  runtime.KubernetesRevisionStage
		mutate func(*workcodec.SignedEnvelope)
	}{
		{name: "prepare", stage: runtime.KubernetesPrepare},
		{name: "shift", stage: runtime.KubernetesShift, mutate: func(w *workcodec.SignedEnvelope) {
			input := w.Input.GetEnsureRevision()
			input.KubernetesStage, input.ExpectedActiveRevisionId = workcodec.KubernetesShift, (work.ID{10}).String()
		}},
		{name: "missing stage", mutate: func(w *workcodec.SignedEnvelope) {
			w.Input.GetEnsureRevision().KubernetesStage = workcodec.KubernetesStageUnspecified
		}},
		{name: "prepare with previous revision", mutate: func(w *workcodec.SignedEnvelope) {
			w.Input.GetEnsureRevision().ExpectedActiveRevisionId = (work.ID{10}).String()
		}},
		{name: "namespace", mutate: func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().Settings.Namespace = "other" }},
		{name: "invalid port", mutate: func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().Ports[0].Port = 65537 }},
		{name: "probe port", mutate: func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().Settings.Readiness.Port = 8080 }},
		{name: "unsupported settings", mutate: func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().Settings.MemoryLimitBytes = 1024 }},
		{name: "resource", mutate: func(w *workcodec.SignedEnvelope) { w.ResourceId = (work.ID{12}).String() }},
	} {
		t.Run(tc.name, func(t *testing.T) { checkKubernetesBinding(t, tc.stage, tc.mutate, binder, wire) })
	}
	wrong := binder
	wrong.Target.Kind = work.RuntimeDocker
	if _, err := wrong.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("Kubernetes work bound to another runtime: %v", err)
	}
}

func checkKubernetesBinding(t *testing.T, stage runtime.KubernetesRevisionStage, mutate func(*workcodec.SignedEnvelope), binder KubernetesRevisionBinder, source *workcodec.SignedEnvelope) {
	t.Helper()
	wire := workcodec.Clone(source)
	if mutate != nil {
		mutate(wire)
	}
	digestFixture(t, wire)
	envelope, err := binder.Bind(t.Context(), wire)
	if stage == 0 {
		if !errors.Is(err, workcodec.ErrWorkDenied) {
			t.Fatalf("malformed Kubernetes input accepted: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	spec := envelope.Action().(runtime.KubernetesRevision).Spec()
	if spec.Stage != stage || spec.Ref.ID != runtimeFixtureResource || len(spec.Ports) != 1 || spec.Ports[0].Port != 8080 ||
		spec.Readiness.Path != "/ready" || (spec.ExpectedActiveRevisionID != (work.ID{})) != (stage == runtime.KubernetesShift) ||
		!slices.Equal(spec.RequiredNodeLabels, []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}}) {
		t.Fatalf("incorrect Kubernetes projection: %+v", spec)
	}
}

func clusterRevisionFixture(t *testing.T) (KubernetesRevisionBinder, *workcodec.SignedEnvelope) {
	t.Helper()
	image := bytes.Join([][]byte{
		wireBytes(1, []byte("registry.example/app")), wireBytes(2, bytes.Repeat([]byte{1}, 32)),
	}, nil)
	readiness := bytes.Join([][]byte{wireBytes(1, []byte("/ready")), wireNumber(3, 3), wireNumber(4, 1)}, nil)
	label := bytes.Join([][]byte{wireBytes(1, []byte("example.test/zone")), wireBytes(2, []byte("edge"))}, nil)
	settings := bytes.Join([][]byte{wireBytes(6, readiness), wireBytes(9, []byte("fixture")), wireBytes(11, label)}, nil)
	port := bytes.Join([][]byte{wireBytes(1, []byte("http")), wireNumber(2, 8080), wireBytes(3, []byte("TCP"))}, nil)
	ensure := bytes.Join([][]byte{
		wireBytes(2, []byte(runtimeFixtureResource.String())), wireBytes(3, []byte((work.ID{13}).String())),
		wireBytes(6, image), wireBytes(7, settings), wireBytes(10, port), wireNumber(11, uint64(workcodec.KubernetesPrepare)),
	}, nil)
	wire, target, install := runtimeEnvelope(t, 1, ensure)
	wire.TargetKind, wire.Role, target.Kind = workcodec.ClusterTarget, workcodec.ClusterConnector, work.RuntimeKubernetes
	return KubernetesRevisionBinder{Installation: install, Target: target, Namespace: "fixture", Verify: acceptFixtureSignature}, wire
}

func TestSignedEdgeRouteBinding(t *testing.T) {
	health := bytes.Join([][]byte{wireNumber(1, uint64(workcodec.HTTPProbe)), wireBytes(2, []byte("/ready")),
		wireNumber(3, 9090), wireNumber(4, 200), wireNumber(5, 399), wireNumber(6, 3000), wireNumber(7, 1000)}, nil)
	backend := bytes.Join([][]byte{
		wireBytes(1, []byte((work.ID{14}).String())), wireBytes(2, []byte("10.2.0.1")), wireNumber(3, 8080), wireBytes(5, health),
	}, nil)
	route := bytes.Join([][]byte{
		wireBytes(1, []byte(runtimeFixtureResource.String())), wireBytes(3, []byte("app.example.test")),
		wireNumber(4, uint64(workcodec.EdgeProfile)), wireBytes(6, backend),
	}, nil)
	wire, target, install := runtimeEnvelope(t, 5, route)
	digestFixture(t, wire)
	binder := EdgeRouteBinder{Installation: install, Target: target, Verify: acceptFixtureSignature,
		Peers: []netip.AddrPort{netip.MustParseAddrPort("10.2.0.1:8080"), netip.MustParseAddrPort("10.2.0.1:9090")}}
	envelope, err := binder.Bind(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	intent := envelope.Action().(runtime.EdgeRoute).RouteIntent()
	if intent.Hostname != "app.example.test" || intent.Resource.ID != runtimeFixtureResource ||
		len(intent.Backends) != 1 || intent.Backends[0].Health.Port != 9090 || intent.Backends[0].Health.Interval != 3*time.Second {
		t.Fatalf("incorrect route projection: %+v", intent)
	}
	checkEdgeDenials(t, binder, wire)

	wire.Scope = workcodec.EnvironmentWorkScope
	wire.ProjectId = "00000000-0000-4000-8000-000000000014"
	wire.EnvironmentId = "00000000-0000-4000-8000-000000000015"
	wire.Input.GetApplyRoute().GroupId = (work.ID{15}).String()
	wire.Input.GetApplyRoute().Profile = agentv1.RouteProfile_ROUTE_PROFILE_TUNNEL
	digestFixture(t, wire)
	envelope, err = binder.BindExposure(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	action, ok := envelope.Action().(workcodec.EdgeRouteAction)
	if !ok || action.Profile != "tunnel" || action.Intent.Hostname != "app.example.test" {
		t.Fatalf("signed tunnel profile was lost: %+v", envelope.Action())
	}
	binder.Peers = binder.Peers[:1]
	if _, err := binder.BindExposure(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("tunnel route used an unapproved health port: %v", err)
	}
}

func checkEdgeDenials(t *testing.T, binder EdgeRouteBinder, source *workcodec.SignedEnvelope) {
	t.Helper()
	for _, peers := range [][]netip.AddrPort{nil, binder.Peers[:1]} {
		candidate := binder
		candidate.Peers = peers
		if _, err := candidate.Bind(t.Context(), source); !errors.Is(err, workcodec.ErrWorkDenied) {
			t.Fatalf("unapproved endpoint accepted with peers %v: %v", peers, err)
		}
	}
	// Even a stale operator allowlist entry cannot authorize the metadata IP.
	metadata := workcodec.Clone(source)
	metadata.Input.GetApplyRoute().Backends[0].PrivateAddress = "100.100.100.200"
	digestFixture(t, metadata)
	candidate := binder
	candidate.Peers = []netip.AddrPort{netip.MustParseAddrPort("100.100.100.200:8080"), netip.MustParseAddrPort("100.100.100.200:9090")}
	if _, err := candidate.Bind(t.Context(), metadata); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("metadata endpoint accepted: %v", err)
	}
	for _, mutate := range []func(*workcodec.SignedEnvelope){
		func(w *workcodec.SignedEnvelope) { w.Input.GetApplyRoute().Namespace = "other" },
		func(w *workcodec.SignedEnvelope) {
			w.Input.GetApplyRoute().Backends[0].PrivateAddress = "100.100.100.200"
		},
		func(w *workcodec.SignedEnvelope) { w.Input.GetApplyRoute().Backends[0].Health.Port = 65536 },
		func(w *workcodec.SignedEnvelope) { w.ResourceFence = 0 },
		func(w *workcodec.SignedEnvelope) { w.AgentId = (work.ID{99}).String() },
	} {
		wire := workcodec.Clone(source)
		mutate(wire)
		digestFixture(t, wire)
		if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
			t.Fatalf("malformed edge route accepted: %v", err)
		}
	}
}

func acceptFixtureSignature(context.Context, string, []byte, []byte) error { return nil }

func runtimeEnvelope(t *testing.T, action uint64, payload []byte) (*workcodec.SignedEnvelope, runtime.TargetRef, work.ID) {
	t.Helper()
	_, _, wire := fixtureEnvelope(t)
	targetID, err := work.ParseID(wire.TargetId)
	if err != nil {
		t.Fatal(err)
	}
	wire.Input, err = workcodec.DecodeEnvelopeInput(wireBytes(action, payload))
	if err != nil {
		t.Fatal(err)
	}
	// The input action fields and Action enum values are aligned in work.proto.
	if action == 1 {
		wire.Action = 1
	} else {
		wire.Action = 5
	}
	wire.ResourceId = runtimeFixtureResource.String()
	return wire, runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: targetID, AgentID: targetID}, targetID
}

func digestFixture(t *testing.T, wire *workcodec.SignedEnvelope) {
	t.Helper()
	input, err := workcodec.InputDigest(wire.Input)
	if err != nil {
		t.Fatal(err)
	}
	wire.InputDigest = input[:]
	digest, err := workcodec.WorkDigest(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire.WorkDigest = digest[:]
}

// The fixture uses the same protobuf wire boundary as received work.
func wireBytes(field uint64, payload []byte) []byte {
	tag := binary.AppendUvarint(nil, field<<3|2)
	return append(binary.AppendUvarint(tag, uint64(len(payload))), payload...)
}

func wireNumber(field, value uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, field<<3), value)
}
