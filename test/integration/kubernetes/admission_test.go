//go:build integration

package kubernetes_test

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	admission "k8s.io/api/admissionregistration/v1"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

type admissionCase struct {
	name, rule, message string
	dryRun              func(context.Context) error
}

func testAdmissionBoundary(t *testing.T, admin, connector client.Interface, ns string, ref runtime.ResourceRef) {
	t.Helper()
	t.Run("WorkloadAdmission", func(t *testing.T) {
		workload, service := admissionFixtures(t, connector, ns, ref)
		tests := addDeploymentAdmissionCases(t, connector, ns, workload)
		tests = append(tests, addServiceAdmissionCases(t, connector, ns, service)...)
		mutated := map[string]bool{}
		for _, sample := range tests {
			t.Run(sample.name, func(t *testing.T) {
				if err := sample.dryRun(t.Context()); !admissionDenied(err, sample) {
					t.Fatalf("expected denial by validation %q: %v", sample.message, err)
				}
				// Mutate only the chartered fixture policies on the isolated cluster.
				key := sample.rule + sample.message
				if os.Getenv("R3B_ENCRYPTION_VERIFIED") == "1" && !mutated[key] {
					mutated[key] = true
					t.Run("Mutation", func(t *testing.T) { checkAdmissionMutation(t, admin, sample) })
				}
			})
		}
	})
}

func admissionFixtures(t *testing.T, connector client.Interface, ns string, ref runtime.ResourceRef) (*apps.Deployment, *core.Service) {
	t.Helper()
	current := readService(t, connector, ns, ref)
	items, err := connector.AppsV1().Deployments(ns).List(t.Context(), meta.ListOptions{
		LabelSelector: "codename.example/revision=" + current.Spec.Selector["codename.example/revision"],
	})
	check(t, err)
	if len(items.Items) != 1 {
		t.Fatalf("expected one selected revision, got %d", len(items.Items))
	}
	return &items.Items[0], current
}

func addDeploymentAdmissionCases(t *testing.T, connector client.Interface, ns string, current *apps.Deployment) []admissionCase {
	t.Helper()
	deployments := connector.AppsV1().Deployments(ns)
	create := meta.CreateOptions{DryRun: []string{meta.DryRunAll}}
	patch := meta.PatchOptions{DryRun: []string{meta.DryRunAll}}
	fixture := current.DeepCopy()
	fixture.ObjectMeta = meta.ObjectMeta{GenerateName: "codename-policy-check-"}
	_, err := deployments.Create(t.Context(), fixture, create)
	check(t, err)
	_, err = deployments.Patch(t.Context(), current.Name, types.MergePatchType, []byte(`{}`), patch)
	check(t, err)

	var cases []admissionCase
	policy := ns + "-" + os.Getenv("R3B_CONNECTOR") + "-workload"
	for _, sample := range []struct {
		name, message string
		change        func(*core.PodSpec)
	}{
		{"UnsignedVolume", "볼륨", func(p *core.PodSpec) {
			p.Volumes = []core.Volume{{Name: "extra", VolumeSource: core.VolumeSource{EmptyDir: &core.EmptyDirVolumeSource{}}}}
		}},
		{"UnspecifiedAccount", "ServiceAccount가 필요", func(p *core.PodSpec) {
			p.ServiceAccountName, p.DeprecatedServiceAccount = "", ""
		}},
		{"UnspecifiedAutomount", "자동 마운트", func(p *core.PodSpec) { p.AutomountServiceAccountToken = nil }},
		{"ExtraContainer", "단일 앱 컨테이너", func(p *core.PodSpec) {
			container := p.Containers[0].DeepCopy()
			container.Name, container.Ports = "extra", nil
			container.ReadinessProbe = nil
			p.Containers = append(p.Containers, *container)
		}},
		{"InitContainer", "initContainers", func(p *core.PodSpec) {
			container := p.Containers[0].DeepCopy()
			container.Name, container.Ports = "extra", nil
			container.ReadinessProbe = nil
			p.InitContainers = []core.Container{*container}
		}},
		{"UnsignedConfigSource", "envFrom", func(p *core.PodSpec) {
			p.Containers[0].EnvFrom = []core.EnvFromSource{{ConfigMapRef: &core.ConfigMapEnvSource{
				LocalObjectReference: core.LocalObjectReference{Name: "fixture-config"},
			}}}
		}},
		{"UnsignedValueSource", "valueFrom", func(p *core.PodSpec) {
			p.Containers[0].Env = []core.EnvVar{{Name: "FIXTURE", ValueFrom: &core.EnvVarSource{
				FieldRef: &core.ObjectFieldSelector{FieldPath: "metadata.name"},
			}}}
		}},
		{"NodeName", "nodeName", func(p *core.PodSpec) { p.NodeName = "fixture-node" }},
		{"Tolerations", "tolerations", func(p *core.PodSpec) {
			p.Tolerations = []core.Toleration{{Key: "fixture", Operator: core.TolerationOpExists}}
		}},
		{"ImagePullSecrets", "imagePullSecrets", func(p *core.PodSpec) {
			p.ImagePullSecrets = []core.LocalObjectReference{{Name: "fixture"}}
		}},
	} {
		cases = append(cases, admissionCase{name: sample.name, rule: policy, message: sample.message, dryRun: func(ctx context.Context) error {
			candidate := fixture.DeepCopy()
			sample.change(&candidate.Spec.Template.Spec)
			_, err := deployments.Create(ctx, candidate, create)
			return err
		}})
	}
	t.Run("WorkloadUpdate", func(t *testing.T) {
		_, err := deployments.Patch(t.Context(), current.Name, types.MergePatchType,
			[]byte(`{"spec":{"template":{"spec":{"automountServiceAccountToken":true}}}}`), patch)
		if !admissionDenied(err, admissionCase{rule: policy, message: "자동 마운트"}) {
			t.Fatalf("expected a deployment update denial: %v", err)
		}
	})
	return cases
}

func addServiceAdmissionCases(t *testing.T, connector client.Interface, ns string, current *core.Service) []admissionCase {
	t.Helper()
	services := connector.CoreV1().Services(ns)
	create, update := meta.CreateOptions{DryRun: []string{meta.DryRunAll}}, meta.UpdateOptions{DryRun: []string{meta.DryRunAll}}
	fixture := &core.Service{ObjectMeta: meta.ObjectMeta{GenerateName: "codename-policy-check-"}, Spec: core.ServiceSpec{
		Type: core.ServiceTypeClusterIP, Selector: map[string]string{"app": "codename-policy-check"},
		Ports: []core.ServicePort{{Name: "http", Port: 8080}},
	}}
	_, err := services.Create(t.Context(), fixture, create)
	check(t, err)
	_, err = services.Update(t.Context(), current, update)
	check(t, err)

	policy := ns + "-" + os.Getenv("R3B_CONNECTOR") + "-service"
	var cases []admissionCase
	for _, sample := range []struct {
		name, message string
		change        func(*core.ServiceSpec)
	}{
		{"ExternalIPs", "externalIPs", func(s *core.ServiceSpec) { s.ExternalIPs = []string{"192.0.2.1"} }},
		{"ExternalName", "ClusterIP 유형", func(s *core.ServiceSpec) {
			s.Type, s.ExternalName, s.Selector = core.ServiceTypeExternalName, "fixture.example.invalid", nil
		}},
		{"NodePort", "ClusterIP 유형", func(s *core.ServiceSpec) { s.Type = core.ServiceTypeNodePort }},
		{"LoadBalancer", "ClusterIP 유형", func(s *core.ServiceSpec) { s.Type = core.ServiceTypeLoadBalancer }},
	} {
		cases = append(cases, admissionCase{name: sample.name, rule: policy, message: sample.message, dryRun: func(ctx context.Context) error {
			candidate := fixture.DeepCopy()
			sample.change(&candidate.Spec)
			_, err := services.Create(ctx, candidate, create)
			return err
		}})
	}
	t.Run("ServiceUpdate", func(t *testing.T) {
		candidate := current.DeepCopy()
		candidate.Spec.ExternalIPs = []string{"192.0.2.1"}
		_, err := services.Update(t.Context(), candidate, update)
		if !admissionDenied(err, admissionCase{rule: policy, message: "externalIPs"}) {
			t.Fatalf("expected a service update denial: %v", err)
		}
	})
	return cases
}

func admissionDenied(err error, sample admissionCase) bool {
	return apierrors.IsForbidden(err) && strings.Contains(err.Error(),
		fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request:", sample.rule, sample.rule)) &&
		strings.Contains(err.Error(), sample.message)
}

func checkAdmissionMutation(t *testing.T, admin client.Interface, sample admissionCase) {
	t.Helper()
	policies := admin.AdmissionregistrationV1().ValidatingAdmissionPolicies()
	update := func(ctx context.Context, mutate func(*admission.ValidatingAdmissionPolicy) error) error {
		return retry.RetryOnConflict(retry.DefaultRetry, func() error {
			policy, err := policies.Get(ctx, sample.rule, meta.GetOptions{})
			if err != nil {
				return err
			}
			if err := mutate(policy); err != nil {
				return err
			}
			_, err = policies.Update(ctx, policy, meta.UpdateOptions{})
			return err
		})
	}
	var original []admission.Validation
	err := update(t.Context(), func(policy *admission.ValidatingAdmissionPolicy) error {
		original = slices.Clone(policy.Spec.Validations)
		policy.Spec.Validations = slices.DeleteFunc(policy.Spec.Validations, func(rule admission.Validation) bool {
			return strings.Contains(rule.Message, sample.message)
		})
		if len(original)-len(policy.Spec.Validations) != 1 {
			return fmt.Errorf("expected to remove one validation for %q", sample.message)
		}
		return nil
	})
	check(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := update(ctx, func(policy *admission.ValidatingAdmissionPolicy) error {
			policy.Spec.Validations = original
			return nil
		}); err != nil {
			t.Error(err)
			return
		}
		if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 7*time.Second, true, func(ctx context.Context) (bool, error) {
			err := sample.dryRun(ctx)
			return admissionDenied(err, sample), nil
		}); err != nil {
			t.Errorf("restored rule did not deny the dry-run: %v", err)
		}
	})
	err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 7*time.Second, true, func(ctx context.Context) (bool, error) {
		err := sample.dryRun(ctx)
		return err == nil, nil
	})
	check(t, err)
	t.Logf("removing %q makes the denial assertion fail", sample.message)
}
