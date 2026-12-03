package kubernetes

import (
	"errors"
	"reflect"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestPlacementProfiles(t *testing.T) {
	for _, tt := range []struct {
		name      string
		profile   string
		configure func(*runtime.ResolvedPlacement, *runtime.Observation)
		wantErr   error
		code      string
		field     string
	}{
		{name: "gateway", profile: runtime.ProfileGateway},
		{name: "ingress", profile: runtime.ProfileIngress},
		{name: "fixed node", configure: func(p *runtime.ResolvedPlacement, _ *runtime.Observation) {
			p.Kubernetes.FixedNode = "node"
		}, wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001)},
		{name: "exclusive volume", configure: func(p *runtime.ResolvedPlacement, _ *runtime.Observation) {
			p.Kubernetes.ExclusiveVolume = true
		}, wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001)},
		{name: "single writer without observation", configure: func(p *runtime.ResolvedPlacement, o *runtime.Observation) {
			p.Kubernetes.SingleWriter = true
			*o = runtime.Observation{}
		}, wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001)},
		{name: "fixed exclusive volume on ingress", profile: runtime.ProfileIngress,
			configure: func(p *runtime.ResolvedPlacement, _ *runtime.Observation) {
				p.Kubernetes.FixedNode = "node"
				p.Kubernetes.ExclusiveVolume = true
				p.Kubernetes.SingleWriter = true
				p.Kubernetes.Replicas = 1
			}, wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001), field: "F-PLC-009"},
		{name: "unsupported runtime capability", configure: func(_ *runtime.ResolvedPlacement, o *runtime.Observation) {
			o.Kubernetes.Capabilities.Unsupported = true
		}, wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001), field: "runtime"},
		{name: "unknown profile", profile: "unknown", wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001)},
		{name: "unverified", configure: func(p *runtime.ResolvedPlacement, o *runtime.Observation) {
			p.Kubernetes.NodeRequirements = []runtime.KubernetesNodeRequirement{{Key: "zone", Value: "test", Operator: runtime.KubernetesNodeEquals}}
			o.Kubernetes.Capabilities.Diagnostics = runtime.Diagnostics{{Code: "unverified", Field: "psa"}}
		}, wantErr: runtime.ErrObservationOnly, code: string(errcode.RUN002)},
		{name: "newer generation", configure: func(_ *runtime.ResolvedPlacement, o *runtime.Observation) {
			o.Resource.Generation = 2
		}, wantErr: errcode.AGENT003},
		{name: "newer fence", configure: func(_ *runtime.ResolvedPlacement, o *runtime.Observation) {
			o.Resource.Fence = 2
		}, wantErr: errcode.AGENT003},
		{name: "wrong observation", configure: func(_ *runtime.ResolvedPlacement, o *runtime.Observation) {
			o.Target.TargetID = work.ID{99}
		}, wantErr: errcode.RUN002},
		{name: "missing Kubernetes placement", configure: func(p *runtime.ResolvedPlacement, _ *runtime.Observation) {
			p.Kubernetes = nil
		}, wantErr: runtime.ErrInvalidPlacement, code: string(errcode.REQ006)},
		{name: "missing Kubernetes observation", configure: func(_ *runtime.ResolvedPlacement, o *runtime.Observation) {
			o.Kubernetes = nil
		}, wantErr: runtime.ErrObservationOnly},
		{name: "tagged repository", configure: func(p *runtime.ResolvedPlacement, _ *runtime.Observation) {
			p.Kubernetes.Repository = "registry.example/app:tag"
		}, wantErr: runtime.ErrInvalidPlacement, code: string(errcode.REQ006)},
		{name: "invalid host", configure: func(p *runtime.ResolvedPlacement, _ *runtime.Observation) {
			p.Kubernetes.Hostname = "*.foo.example"
		}, wantErr: runtime.ErrInvalidPlacement, code: string(errcode.REQ006)},
		{name: "unsupported node label operator", configure: func(p *runtime.ResolvedPlacement, o *runtime.Observation) {
			p.Kubernetes.NodeRequirements = []runtime.KubernetesNodeRequirement{{Key: "zone", Value: "test", Operator: "In"}}
			o.Kubernetes.Capabilities.KubernetesNodeLabels = []map[string]string{{"zone": "test"}}
		}, wantErr: runtime.ErrUnsupported, code: string(errcode.RUN001)},
		{name: "no node matches all labels", configure: func(p *runtime.ResolvedPlacement, o *runtime.Observation) {
			p.Kubernetes.NodeRequirements = []runtime.KubernetesNodeRequirement{
				{Key: "zone", Value: "test", Operator: runtime.KubernetesNodeEquals},
				{Key: "dedicated", Value: "", Operator: runtime.KubernetesNodeEquals},
			}
			o.Kubernetes.Capabilities.KubernetesNodeLabels = []map[string]string{{"zone": "test"}, {"dedicated": ""}}
		}, wantErr: runtime.ErrInvalidPlacement, code: string(errcode.REQ006)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			placement, observation := placementFixture(tt.profile)
			if tt.configure != nil {
				tt.configure(&placement, &observation)
			}
			capabilities := runtime.CapabilitySet{}
			if observation.Kubernetes != nil {
				capabilities = observation.Kubernetes.Capabilities
			}
			p := Planner{}
			result, err := p.Plan(placement, observation)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("plan error = %v, want %v", err, tt.wantErr)
			}
			diagnostics := p.Validate(placement, capabilities)
			if tt.wantErr != nil {
				assertRejected(t, result, diagnostics, tt.code, tt.field)
				return
			}
			if len(diagnostics) != 0 {
				t.Fatalf("valid plan diagnostics: %+v", diagnostics)
			}
			assertEffects(t, result, placement, capabilities.RoutingProfile)
			retry, err := p.Plan(placement, observation)
			if err != nil || !reflect.DeepEqual(result, retry) {
				t.Fatalf("planning changed for identical input: %+v %v", retry, err)
			}
		})
	}
}

func assertRejected(t *testing.T, result runtime.RuntimePlan, diagnostics runtime.Diagnostics, code, field string) {
	t.Helper()
	if !reflect.DeepEqual(result, runtime.RuntimePlan{}) {
		t.Fatalf("rejection produced effects: %+v", result)
	}
	if code != "" && (len(diagnostics) != 1 || diagnostics[0].Code != code) {
		t.Fatalf("diagnostics = %+v, want %s", diagnostics, code)
	}
	if field != "" && (len(diagnostics) != 1 || diagnostics[0].Field != field) {
		t.Fatalf("diagnostics = %+v, want field %q", diagnostics, field)
	}
}

func assertEffects(t *testing.T, result runtime.RuntimePlan, placement runtime.ResolvedPlacement, profile string) {
	t.Helper()
	if len(result.Actions) != 3 || result.Resource != placement.Resource || result.Target != placement.Target {
		t.Fatalf("unexpected plan: %+v", result)
	}
	revision, ok := result.Actions[0].(runtime.KubernetesRevision)
	rollout := revision.Spec()
	if !ok || rollout.Ref != placement.Resource || rollout.Digest != placement.ImageDigest ||
		rollout.Stage != runtime.KubernetesPrepare || rollout.RevisionID != placement.RevisionID || rollout.Replicas != placement.Kubernetes.Replicas {
		t.Fatalf("unexpected rollout: %+v", result.Actions[0])
	}
	action, ok := result.Actions[2].(runtime.KubernetesRoute)
	route := action.Spec()
	if !ok || route.Ref != placement.Resource || route.Profile != profile || route.Hostname != placement.Kubernetes.Hostname ||
		route.Port != rollout.Port {
		t.Fatalf("unexpected route: %+v", result.Actions[2])
	}
}

func placementFixture(profile string) (runtime.ResolvedPlacement, runtime.Observation) {
	if profile == "" {
		profile = runtime.ProfileGateway
	}
	target := work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{1}, AgentID: work.ID{2}}
	placement := runtime.ResolvedPlacement{
		Target: target, Resource: work.ResourceRef{ID: work.ID{3}, Generation: 1, Fence: 1},
		RevisionID: work.ID{4}, ImageDigest: work.Digest{5},
		Kubernetes: &runtime.KubernetesPlacement{
			Repository: "registry.example/app", Replicas: 2, Port: 8080, Hostname: "app.test",
		},
	}
	observation := runtime.Observation{Target: target, Kubernetes: &runtime.KubernetesObservation{
		Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeKubernetes, RoutingProfile: profile},
	}}
	return placement, observation
}

func TestNamedServicePortKeptAcrossRevisions(t *testing.T) {
	placement, observation := placementFixture(runtime.ProfileGateway)
	placement.Kubernetes.Port = 0
	placement.Kubernetes.Ports = []runtime.KubernetesPort{{Name: "app", Port: 8081}}
	placement.Kubernetes.RoutePort = "app"
	observation.Kubernetes.ServicePorts = []runtime.KubernetesPort{{Name: "app", Port: 80}}
	result, err := (Planner{}).Plan(placement, observation)
	if err != nil {
		t.Fatal(err)
	}
	if route := result.Actions[2].(runtime.KubernetesRoute).Spec(); route.PortName != "app" || route.Port != 80 {
		t.Fatalf("route moved from its stable named port: %+v", route)
	}
	placement.Kubernetes.Ports = []runtime.KubernetesPort{{Name: "metrics", Port: 8082}}
	if _, err := (Planner{}).Plan(placement, observation); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("routed name removal: %v", err)
	}
}
