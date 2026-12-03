//go:build integration

package kubernetes_test

import (
	"strings"
	"testing"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	client "k8s.io/client-go/kubernetes"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

func testAdmissionBoundary(t *testing.T, connector client.Interface, namespace string, ref runtime.ResourceRef) {
	t.Helper()
	t.Run("WorkloadAdmission", func(t *testing.T) {
		deployments := connector.AppsV1().Deployments(namespace)
		created, err := deployments.Get(t.Context(), objectName(ref), meta.GetOptions{})
		check(t, err)
		fixture := created.DeepCopy()
		fixture.ObjectMeta = meta.ObjectMeta{Name: namespace + "-policy-check"}
		fixture.Status = *created.Status.DeepCopy()
		dryRun := meta.CreateOptions{DryRun: []string{meta.DryRunAll}}
		_, err = deployments.Create(t.Context(), fixture, dryRun)
		check(t, err)

		for _, sample := range []struct {
			name, message string
			change        func(*core.PodSpec)
		}{
			{"UnsignedVolume", "볼륨", func(p *core.PodSpec) {
				p.Volumes = []core.Volume{{Name: "extra", VolumeSource: core.VolumeSource{EmptyDir: &core.EmptyDirVolumeSource{}}}}
			}},
			{"UnspecifiedAccount", "ServiceAccount", func(p *core.PodSpec) { p.ServiceAccountName = "" }},
			{"UnspecifiedAutomount", "자동 마운트", func(p *core.PodSpec) { p.AutomountServiceAccountToken = nil }},
			{"UnsignedConfigSource", "환경 변수 참조", func(p *core.PodSpec) {
				p.Containers[0].EnvFrom = []core.EnvFromSource{{ConfigMapRef: &core.ConfigMapEnvSource{
					LocalObjectReference: core.LocalObjectReference{Name: "fixture-config"},
				}}}
			}},
		} {
			t.Run(sample.name, func(t *testing.T) {
				candidate := fixture.DeepCopy()
				sample.change(&candidate.Spec.Template.Spec)
				_, err := deployments.Create(t.Context(), candidate, dryRun)
				if err == nil || !strings.Contains(err.Error(), sample.message) {
					t.Fatalf("expected validating admission policy denial: %v", err)
				}
			})
		}
	})
}
