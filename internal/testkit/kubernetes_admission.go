package testkit

import core "k8s.io/api/core/v1"

type KubernetesAdmissionCase[T any] struct {
	Name, Message string
	Change        func(*T)
}

// KubernetesDeploymentAdmissionCases changes one field at a time on a valid pod template.
func KubernetesDeploymentAdmissionCases() []KubernetesAdmissionCase[core.PodSpec] {
	return []KubernetesAdmissionCase[core.PodSpec]{
		{"UnsignedVolume", "볼륨", func(p *core.PodSpec) {
			p.Volumes = []core.Volume{{Name: "extra", VolumeSource: core.VolumeSource{EmptyDir: &core.EmptyDirVolumeSource{}}}}
		}},
		{"DifferentAccount", "ServiceAccount가 필요", func(p *core.PodSpec) {
			p.ServiceAccountName, p.DeprecatedServiceAccount = "fixture-workload", ""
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
		{"Affinity", "affinity", func(p *core.PodSpec) { p.Affinity = &core.Affinity{NodeAffinity: &core.NodeAffinity{}} }},
		{"Tolerations", "tolerations", func(p *core.PodSpec) {
			p.Tolerations = []core.Toleration{{Key: "fixture", Operator: core.TolerationOpExists}}
		}},
		{"ImagePullSecrets", "imagePullSecrets", func(p *core.PodSpec) {
			p.ImagePullSecrets = []core.LocalObjectReference{{Name: "fixture"}}
		}},
	}
}

// KubernetesServiceAdmissionCases changes one rule at a time on a ClusterIP service.
func KubernetesServiceAdmissionCases() []KubernetesAdmissionCase[core.ServiceSpec] {
	return []KubernetesAdmissionCase[core.ServiceSpec]{
		{"ExternalIPs", "externalIPs", func(s *core.ServiceSpec) { s.ExternalIPs = []string{"192.0.2.1"} }},
		{"ExternalName", "ClusterIP 유형", func(s *core.ServiceSpec) {
			s.Type, s.ExternalName, s.Selector = core.ServiceTypeExternalName, "fixture.example.invalid", nil
		}},
		{"NodePort", "ClusterIP 유형", func(s *core.ServiceSpec) { s.Type = core.ServiceTypeNodePort }},
		{"LoadBalancer", "ClusterIP 유형", func(s *core.ServiceSpec) { s.Type = core.ServiceTypeLoadBalancer }},
	}
}
