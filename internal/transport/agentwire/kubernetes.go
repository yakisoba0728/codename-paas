package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// KubernetesRevisionInput encodes a planned revision for the cluster connector.
func KubernetesRevisionInput(action runtime.KubernetesRevision, namespace string) (*agentv1.WorkInput, error) {
	spec := action.Spec()
	if action.Kind() == 0 || namespace == "" || spec.Replicas != 1 || spec.Stage == 0 {
		return nil, errcode.REQ006
	}
	var stage agentv1.KubernetesRevisionStage
	switch spec.Stage {
	case runtime.KubernetesPrepare:
		stage = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_PREPARE
	case runtime.KubernetesShift:
		stage = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_SHIFT
	case runtime.KubernetesRestart:
		stage = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_RESTART
	}
	settings := &agentv1.WorkloadSettings{Namespace: namespace}
	for _, label := range spec.RequiredNodeLabels {
		settings.RequiredNodeLabels = append(settings.RequiredNodeLabels, &agentv1.NodeLabel{Key: label.Key, Value: label.Value})
	}
	for _, entry := range spec.Environment {
		settings.Environment = append(settings.Environment, &agentv1.EnvironmentEntry{Key: entry.Key, Value: entry.Value})
	}
	if spec.Readiness != (runtime.KubernetesReadiness{}) {
		interval, timeout := spec.Readiness.IntervalSeconds, spec.Readiness.TimeoutSeconds
		if interval < 1 || interval > 300 || timeout < 1 || timeout > 60 {
			return nil, errcode.REQ006
		}
		settings.Readiness = &agentv1.ProbeSpec{HttpPath: spec.Readiness.Path,
			IntervalSeconds: uint32(interval), TimeoutSeconds: uint32(timeout)}
	}
	revision := &agentv1.EnsureRevision{
		ServiceId: spec.Ref.ID.String(), RevisionId: spec.RevisionID.String(), Settings: settings, KubernetesStage: stage, RestartOrdinal: spec.RestartOrdinal,
		Image: &agentv1.ImageReference{Repository: spec.Repository, Digest: spec.Digest[:]},
	}
	if spec.ExpectedActiveRevisionID != (work.ID{}) {
		revision.ExpectedActiveRevisionId = spec.ExpectedActiveRevisionID.String()
	}
	if spec.Port != 0 {
		revision.Ports = append(revision.Ports, &agentv1.ServicePort{Name: "http", Port: uint32(spec.Port)})
	}
	for _, port := range spec.Ports {
		revision.Ports = append(revision.Ports, &agentv1.ServicePort{Name: port.Name, Port: uint32(port.Port)})
	}
	return &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: revision}}, nil
}
