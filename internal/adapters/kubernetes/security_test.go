package kubernetes

import (
	"errors"
	"testing"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
)

func guardedRevision() runtime.KubernetesRevisionSpec {
	return runtime.KubernetesRevisionSpec{
		Ref: fixtureRef(), RevisionID: work.ID{9}, Repository: "registry.example/app", Digest: work.Digest{7}, Port: 8080, Replicas: 1,
	}
}

func TestKubernetesReportsStoredStampAndRejectsStaleWork(t *testing.T) {
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	stale := guardedRevision()
	current := stale
	current.Ref.Fence++
	current.Ref.Generation++
	checkApply(t, executor, revisionAction(t, current))

	requested := current.Ref
	requested.Generation++
	requested.Fence++
	observation, err := executor.Observe(t.Context(), executor.config.Target, requested)
	if err != nil || observation.Resource != current.Ref || observation.RevisionID != current.RevisionID {
		t.Fatalf("observation = %+v, %v; want current stamp %v", observation, err, current.Ref)
	}
	wanted := executor.metadata(stale.Ref)
	active, err := executor.kube.CoreV1().Services(executor.config.Namespace).Get(t.Context(), wanted.Name, meta.GetOptions{})
	if err != nil || !errors.Is(ownership(active, &wanted), ErrStaleResource) {
		t.Fatalf("stored Service must reject an older stamp: %v", err)
	}
	posts, patches := server.counts()
	receipt, err := executor.Apply(t.Context(), bound(t, executor, revisionAction(t, stale)))
	if !errors.Is(err, errcode.AGENT003) || receipt.Code != string(errcode.AGENT003) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("expected stale work rejection: %+v %v", receipt, err)
	}
	if gotPosts, gotPatches := server.counts(); gotPosts != posts || gotPatches != patches {
		t.Fatal("stale work attempted writes")
	}
}

func TestKubernetesEnvelopeRejectsDifferentAgent(t *testing.T) {
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	action := revisionAction(t, guardedRevision())
	correct := bound(t, executor, action)
	target := correct.Target()
	target.AgentID[0] ^= 0xff
	wrong, err := runtime.BindVerifiedEnvelope(correct.Key(), target, action, correct.Digest())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := executor.Apply(t.Context(), wrong)
	if errcode.Of(err) != errcode.AGENT003 || receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.AGENT003) {
		t.Fatalf("target binding was not rejected: %+v %v", receipt, err)
	}
	if posts, patches := server.counts(); posts != 0 || patches != 0 {
		t.Fatal("wrong target attempted writes")
	}
}

func TestExplicitHTTPReadiness(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	action := guardedRevision()
	action.Readiness = runtime.KubernetesReadiness{Path: "/ready", IntervalSeconds: 12, TimeoutSeconds: 2}
	deployment := executor.deployment(executor.metadata(action.Ref), action)
	probe := deployment.Spec.Template.Spec.Containers[0].ReadinessProbe
	if probe.HTTPGet == nil || probe.HTTPGet.Path != "/ready" || probe.TCPSocket != nil ||
		probe.TimeoutSeconds != 2 || probe.PeriodSeconds != 12 {
		t.Fatalf("explicit HTTP readiness was not retained: %+v", probe)
	}
}

func TestKubernetesWorkloadHardening(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	action := guardedRevision()
	template := &executor.deployment(executor.metadata(action.Ref), action).Spec.Template
	spec := template.Spec
	pod := spec.SecurityContext
	app := spec.Containers[0]
	if !executor.allowedPod(&spec) || !*pod.RunAsNonRoot || *pod.RunAsUser != 10000 || *pod.RunAsGroup != 10000 ||
		pod.SeccompProfile.Type != core.SeccompProfileTypeRuntimeDefault || !*app.SecurityContext.ReadOnlyRootFilesystem ||
		*app.SecurityContext.AllowPrivilegeEscalation || app.SecurityContext.Capabilities.Drop[0] != "ALL" ||
		app.ReadinessProbe.TCPSocket == nil || app.ReadinessProbe.HTTPGet != nil {
		t.Fatalf("unexpected baseline pod hardening: %+v", spec)
	}
	for _, invalid := range testkit.KubernetesDeploymentAdmissionCases() {
		t.Run(invalid.Name, func(t *testing.T) {
			candidate := spec.DeepCopy()
			invalid.Change(candidate)
			if executor.allowedPod(candidate) {
				t.Fatal("unsigned pod field was accepted")
			}
		})
	}
}

func TestKubernetesServiceHardening(t *testing.T) {
	spec := core.ServiceSpec{Type: core.ServiceTypeClusterIP}
	if !allowedService(&spec) {
		t.Fatal("ClusterIP service was rejected")
	}
	for _, invalid := range testkit.KubernetesServiceAdmissionCases() {
		t.Run(invalid.Name, func(t *testing.T) {
			candidate := spec.DeepCopy()
			invalid.Change(candidate)
			if allowedService(candidate) {
				t.Fatal("service boundary accepted a forbidden specification")
			}
		})
	}
}

func TestRevisionRendersRequiredLabelsAndLiteralEnvironment(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	revision := guardedRevision()
	revision.RequiredNodeLabels = []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}}
	revision.Environment = []runtime.KubernetesEnvironment{{Key: "FIXTURE_MARKER", Value: "sample"}}
	deployment := executor.deployment(executor.metadata(revision.Ref), revision)
	pod := deployment.Spec.Template.Spec
	if len(pod.NodeSelector) != 1 || pod.NodeSelector["example.test/zone"] != "edge" {
		t.Fatalf("unexpected required node labels: %+v", pod.NodeSelector)
	}
	if env := pod.Containers[0].Env; len(env) != 1 || env[0].Name != "FIXTURE_MARKER" || env[0].Value != "sample" || env[0].ValueFrom != nil {
		t.Fatalf("unexpected literal application environment: %+v", env)
	}
}
