package agentwire

import (
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func KubernetesCompatibility(base Compatibility) Compatibility {
	base.Capabilities = []string{KubernetesInventoryCapability, work.CapabilityRestart, KubernetesGatewayRouteCapability,
		RouteServingCertificateCapability}
	return base
}

// KubernetesRevisionInput encodes a planned revision for the cluster connector.
func KubernetesRevisionInput(action runtime.KubernetesRevision, namespace string) (*agentv1.WorkInput, error) {
	if action.Kind() == 0 {
		return nil, errcode.REQ006
	}
	return kubernetesRevisionInput(action.Spec(), namespace)
}

// PrepareKubernetesRevision returns the canonical input both the worker and the
// signer derive for one connector revision stage. The resource fence is assigned
// with the signing intent and is not part of the input.
func PrepareKubernetesRevision(spec runtime.KubernetesRevisionSpec, namespace string) (SignerInput, []byte, error) {
	if spec.Ref.ID == (work.ID{}) || spec.RevisionID == (work.ID{}) || spec.Digest == (work.Digest{}) || spec.Repository == "" {
		return SignerInput{}, nil, errcode.REQ006
	}
	message, err := kubernetesRevisionInput(spec, namespace)
	if err != nil {
		return SignerInput{}, nil, err
	}
	return canonicalSignerInput(message)
}

// PrepareKubernetesRetirement returns the canonical input for removing a drained revision.
func PrepareKubernetesRetirement(service, revision work.ID, namespace string, drain time.Duration) (SignerInput, []byte, error) {
	if service == (work.ID{}) || revision == (work.ID{}) || namespace == "" ||
		drain < time.Second || drain > 300*time.Second || drain%time.Second != 0 {
		return SignerInput{}, nil, errcode.REQ006
	}
	return canonicalSignerInput(&agentv1.WorkInput{Action: &agentv1.WorkInput_RetireRevision{RetireRevision: &agentv1.RetireRevision{
		ServiceId: service.String(), RevisionId: revision.String(), Namespace: namespace,
		DrainTimeoutSeconds: uint32(drain / time.Second),
	}}})
}

// ConnectorRevision is what a signed connector revision input says about the
// stable Service selector.
type ConnectorRevision struct {
	Stage                       runtime.KubernetesRevisionStage
	Service, Revision, Expected work.ID
	Namespace                   string
	Ordinal                     uint64
}

// ReadConnectorRevision decodes a retained connector revision input.
func ReadConnectorRevision(raw []byte) (ConnectorRevision, error) {
	message, err := DecodeEnvelopeInput(raw)
	if err != nil {
		return ConnectorRevision{}, err
	}
	input := message.GetEnsureRevision()
	result := ConnectorRevision{Namespace: input.GetSettings().GetNamespace(), Ordinal: input.GetRestartOrdinal()}
	switch input.GetKubernetesStage() {
	case agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_PREPARE:
		result.Stage = runtime.KubernetesPrepare
	case agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_SHIFT:
		result.Stage = runtime.KubernetesShift
	case agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_RESTART:
		result.Stage = runtime.KubernetesRestart
	case agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_UNSPECIFIED:
		return ConnectorRevision{}, errcode.REQ006
	default:
		return ConnectorRevision{}, errcode.REQ006
	}
	if result.Service, err = work.ParseID(input.GetServiceId()); err != nil {
		return ConnectorRevision{}, errcode.REQ006
	}
	if result.Revision, err = work.ParseID(input.GetRevisionId()); err != nil {
		return ConnectorRevision{}, errcode.REQ006
	}
	if expected := input.GetExpectedActiveRevisionId(); expected != "" {
		if result.Expected, err = work.ParseID(expected); err != nil || result.Expected == (work.ID{}) {
			return ConnectorRevision{}, errcode.REQ006
		}
	}
	if result.Service == (work.ID{}) || result.Revision == (work.ID{}) || result.Namespace == "" {
		return ConnectorRevision{}, errcode.REQ006
	}
	return result, nil
}

// KubernetesActions lists the works a cluster connector session accepts.
func KubernetesActions() map[work.ActionKind]ActionRequirement {
	requirement := ActionRequirement{Version: "0.1.0"}
	return map[work.ActionKind]ActionRequirement{work.ActionEnsureRevision: requirement, work.ActionRetireRevision: requirement,
		work.ActionApplyRoute: workcodec.KubernetesGatewayRouteRequirement()}
}

func canonicalSignerInput(message *agentv1.WorkInput) (SignerInput, []byte, error) {
	raw, err := Encode(message)
	if err != nil {
		return SignerInput{}, nil, err
	}
	parsed, err := DecodeSignerInput(raw)
	return parsed, raw, err
}

func kubernetesRevisionInput(spec runtime.KubernetesRevisionSpec, namespace string) (*agentv1.WorkInput, error) {
	if namespace == "" || spec.Replicas != 1 || spec.Stage == 0 {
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
