package executor

import (
	"context"
	"math"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

// KubernetesRevisionBinder verifies cluster work for the configured enrollment.
// Session.Run supplies the session, freshness and lease checks before execution.
type KubernetesRevisionBinder struct {
	Target       runtime.TargetRef
	Installation work.ID
	Namespace    string
	Verify       func(context.Context, string, []byte, []byte) error
}

func (b KubernetesRevisionBinder) Bind(ctx context.Context, wire *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if b.Verify == nil || b.Target.Kind != work.RuntimeKubernetes || b.Namespace == "" ||
		b.Installation == (work.ID{}) || workcodec.CheckEnvelopeDigests(wire) != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	if wire.TargetKind != workcodec.ClusterTarget || wire.Role != workcodec.ClusterConnector ||
		wire.InstallationId != b.Installation.String() || wire.AgentId != b.Target.AgentID.String() ||
		wire.TargetId != b.Target.TargetID.String() {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	payload, err := workcodec.SigningInput(wire)
	if err != nil || b.Verify(ctx, wire.KeyId, payload, wire.Signature) != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	action, err := b.revision(wire)
	if err != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	organization, orgErr := work.ParseID(wire.OrgId)
	operation, opErr := work.ParseID(wire.OperationId)
	if orgErr != nil || opErr != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	key := work.WorkKey{
		InstallationID: b.Installation, OrganizationID: organization, OperationID: operation,
		Step: work.StepNumber(wire.Step), TargetID: b.Target.TargetID,
	}
	return runtime.BindVerifiedEnvelope(key, b.Target, action, work.Digest(wire.WorkDigest))
}

func (b KubernetesRevisionBinder) revision(wire *workcodec.SignedEnvelope) (runtime.KubernetesRevision, error) {
	input := wire.Input.GetEnsureRevision()
	settings, image := input.GetSettings(), input.GetImage()
	if input == nil || settings.GetNamespace() != b.Namespace || len(image.GetDigest()) != len(work.Digest{}) ||
		len(input.GetVolumes()) != 0 || len(input.GetSecrets()) != 0 || image.GetCredentialVersionId() != "" ||
		unsupportedKubernetesSettings(wire) || input.GetServiceId() != wire.ResourceId {
		return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
	}
	resourceID, resourceErr := work.ParseID(wire.ResourceId)
	revisionID, revisionErr := work.ParseID(input.GetRevisionId())
	if resourceErr != nil || revisionErr != nil {
		return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
	}
	spec := runtime.KubernetesRevisionSpec{
		Ref:        work.ResourceRef{ID: resourceID, Generation: work.Generation(wire.ResourceGeneration), Fence: work.ResourceFence(wire.ResourceFence)},
		RevisionID: revisionID, Repository: image.GetRepository(), Digest: work.Digest(image.GetDigest()), Replicas: 1,
	}
	switch input.GetKubernetesStage() {
	case workcodec.KubernetesStageUnspecified:
		return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
	case workcodec.KubernetesPrepare:
		spec.Stage = runtime.KubernetesPrepare
	case workcodec.KubernetesShift:
		spec.Stage = runtime.KubernetesShift
	default:
		return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
	}
	if prior := input.GetExpectedActiveRevisionId(); prior != "" {
		id, err := work.ParseID(prior)
		if err != nil || id == (work.ID{}) {
			return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
		}
		spec.ExpectedActiveRevisionID = id
	}
	for _, port := range input.GetPorts() {
		if port.GetPort() > math.MaxUint16 || (port.GetProtocol() != "" && port.GetProtocol() != "TCP") {
			return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
		}
		spec.Ports = append(spec.Ports, runtime.KubernetesPort{Name: port.GetName(), Port: uint16(port.GetPort())})
	}
	if probe := settings.GetReadiness(); probe != nil {
		if probe.GetPort() != 0 || probe.GetIntervalSeconds() > 300 || probe.GetTimeoutSeconds() > 60 {
			return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
		}
		spec.Readiness = runtime.KubernetesReadiness{
			Path: probe.GetHttpPath(), IntervalSeconds: int32(probe.GetIntervalSeconds()), TimeoutSeconds: int32(probe.GetTimeoutSeconds()),
		}
	}
	return runtime.NewKubernetesRevision(spec)
}

func unsupportedKubernetesSettings(wire *workcodec.SignedEnvelope) bool {
	settings := wire.Input.GetEnsureRevision().GetSettings()
	return settings.GetCpuRequestMillis() != 0 || settings.GetCpuLimitMillis() != 0 ||
		settings.GetMemoryRequestBytes() != 0 || settings.GetMemoryLimitBytes() != 0 ||
		len(settings.GetEnvironment()) != 0 || settings.GetLiveness() != nil || settings.GetStartup() != nil ||
		settings.GetAvailability() != "" && settings.GetAvailability() != "stateless"
}
