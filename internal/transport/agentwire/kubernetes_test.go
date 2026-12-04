package agentwire

import (
	"bytes"
	"errors"
	"testing"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestKubernetesRevisionInputPreservesConnectorBinding(t *testing.T) {
	revision := work.ID{2}
	for _, stage := range []struct {
		name     string
		kind     runtime.KubernetesRevisionStage
		expected work.ID
		ordinal  uint64
	}{
		{"prepare", runtime.KubernetesPrepare, work.ID{}, 0},
		{"shift", runtime.KubernetesShift, work.ID{3}, 0},
		{"restart", runtime.KubernetesRestart, revision, 7},
	} {
		t.Run(stage.name, func(t *testing.T) {
			spec := runtime.KubernetesRevisionSpec{
				Stage: stage.kind, Ref: work.ResourceRef{ID: work.ID{1}, Generation: 5, Fence: 6},
				RevisionID: revision, ExpectedActiveRevisionID: stage.expected, RestartOrdinal: stage.ordinal,
				Repository: "registry.example.test/workloads/api", Digest: work.Digest{4}, Replicas: 1,
				Readiness:          runtime.KubernetesReadiness{Path: "/ready", IntervalSeconds: 3, TimeoutSeconds: 2},
				Ports:              []runtime.KubernetesPort{{Name: "web", Port: 8080}},
				Environment:        []runtime.KubernetesEnvironment{{Key: "APP_MODE", Value: "reviewed"}},
				RequiredNodeLabels: []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}},
			}
			action, err := runtime.NewKubernetesRevision(spec)
			if err != nil {
				t.Fatal(err)
			}
			verifyKubernetesRevisionInput(t, action, "fixture")
		})
	}
}

func verifyKubernetesRevisionInput(t *testing.T, action runtime.KubernetesRevision, namespace string) {
	t.Helper()
	spec := action.Spec()
	message, err := KubernetesRevisionInput(action, namespace)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := Encode(message)
	if err != nil {
		t.Fatal(err)
	}
	signed, canonical, err := PrepareKubernetesRevision(spec, namespace)
	if err != nil || signed.Action != work.ActionEnsureRevision || !bytes.Equal(encoded, canonical) {
		t.Fatalf("signer and executor did not encode the same input: action=%v error=%v", signed.Action, err)
	}
	retained, err := ReadConnectorRevision(canonical)
	want := ConnectorRevision{Stage: spec.Stage, Service: spec.Ref.ID, Revision: spec.RevisionID,
		Expected: spec.ExpectedActiveRevisionID, Namespace: namespace, Ordinal: spec.RestartOrdinal}
	if err != nil || retained != want {
		t.Fatalf("retained input = %+v, want %+v, error=%v", retained, want, err)
	}
	input := message.GetEnsureRevision()
	if image := input.GetImage(); image.GetRepository() != spec.Repository || !bytes.Equal(image.GetDigest(), spec.Digest[:]) {
		t.Fatal("image repository or digest changed while encoding the revision")
	}
	if ports := input.GetPorts(); len(ports) != 1 || ports[0].GetName() != "web" || ports[0].GetPort() != 8080 {
		t.Fatalf("named ports = %+v", ports)
	}
	settings := input.GetSettings()
	if readiness := settings.GetReadiness(); readiness.GetHttpPath() != "/ready" ||
		readiness.GetIntervalSeconds() != 3 || readiness.GetTimeoutSeconds() != 2 {
		t.Fatalf("readiness settings = %+v", readiness)
	}
	if labels := settings.GetRequiredNodeLabels(); len(labels) != 1 || labels[0].GetKey() != "example.test/zone" || labels[0].GetValue() != "edge" {
		t.Fatalf("required node labels = %+v", labels)
	}
	if environment := settings.GetEnvironment(); len(environment) != 1 || environment[0].GetKey() != "APP_MODE" || environment[0].GetValue() != "reviewed" {
		t.Fatalf("environment = %+v", environment)
	}
}

func TestKubernetesWireRejectsInvalidConnectorInput(t *testing.T) {
	if _, err := KubernetesRevisionInput(runtime.KubernetesRevision{}, "fixture"); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("unbound revision error = %v", err)
	}
	if _, _, err := PrepareKubernetesRevision(runtime.KubernetesRevisionSpec{}, "fixture"); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("unbound signing input error = %v", err)
	}
	if _, err := ReadConnectorRevision([]byte{0xff}); err == nil {
		t.Fatal("malformed connector input was accepted")
	}
}

func TestReadConnectorRevisionRequiresStageAndScope(t *testing.T) {
	for _, check := range []struct {
		name   string
		change func(*agentv1.EnsureRevision)
	}{
		{"unspecified stage", func(revision *agentv1.EnsureRevision) { revision.KubernetesStage = 0 }},
		{"missing service", func(revision *agentv1.EnsureRevision) { revision.ServiceId = "" }},
		{"missing revision", func(revision *agentv1.EnsureRevision) { revision.RevisionId = "" }},
		{"missing namespace", func(revision *agentv1.EnsureRevision) { revision.Settings.Namespace = "" }},
		{"zero expected revision", func(revision *agentv1.EnsureRevision) {
			revision.ExpectedActiveRevisionId = (work.ID{}).String()
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			revision := &agentv1.EnsureRevision{
				ServiceId: (work.ID{1}).String(), RevisionId: (work.ID{2}).String(),
				KubernetesStage: agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_SHIFT,
				Settings:        &agentv1.WorkloadSettings{Namespace: "fixture"},
			}
			check.change(revision)
			message := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: revision}}
			raw, err := Encode(message)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := ReadConnectorRevision(raw); !errors.Is(err, errcode.REQ006) || got != (ConnectorRevision{}) {
				t.Fatalf("retained revision=%+v error=%v, want request rejection", got, err)
			}
		})
	}
}

func TestKubernetesRetirementInputBindsApprovedDrain(t *testing.T) {
	service, revision := work.ID{1}, work.ID{2}
	for _, drain := range []time.Duration{time.Second, 300 * time.Second} {
		input, raw, err := PrepareKubernetesRetirement(service, revision, "fixture", drain)
		if err != nil || input.Action != work.ActionRetireRevision {
			t.Fatalf("drain %s: action=%v error=%v", drain, input.Action, err)
		}
		message, err := DecodeEnvelopeInput(raw)
		if err != nil {
			t.Fatal(err)
		}
		retire := message.GetRetireRevision()
		if retire.GetServiceId() != service.String() || retire.GetRevisionId() != revision.String() ||
			retire.GetNamespace() != "fixture" || time.Duration(retire.GetDrainTimeoutSeconds())*time.Second != drain {
			t.Fatalf("drain %s: retirement input = %+v", drain, retire)
		}
	}
	for _, drain := range []time.Duration{0, time.Second + time.Millisecond, 301 * time.Second} {
		if _, _, err := PrepareKubernetesRetirement(service, revision, "fixture", drain); !errors.Is(err, errcode.REQ006) {
			t.Fatalf("drain %s: error = %v, want request rejection", drain, err)
		}
	}
}
