package executor

import (
	"context"
	"time"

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
	if b.Target.Kind != work.RuntimeKubernetes || b.Namespace == "" {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	key, err := verifyRuntimeWork(ctx, wire, b.Target, b.Installation, workcodec.ClusterTarget, workcodec.ClusterConnector, b.Verify)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	var action work.TypedAction
	if wire.GetInput().GetRetireRevision() != nil {
		action, err = b.retirement(wire)
	} else {
		action, err = b.revision(wire)
	}
	if err != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	return runtime.BindVerifiedEnvelope(key, b.Target, action, work.Digest(wire.WorkDigest))
}

func (b KubernetesRevisionBinder) retirement(wire *workcodec.SignedEnvelope) (runtime.KubernetesRetirement, error) {
	input := wire.GetInput().GetRetireRevision()
	resource, resourceErr := work.ParseID(wire.GetResourceId())
	revision, revisionErr := work.ParseID(input.GetRevisionId())
	if input.GetNamespace() != b.Namespace || input.GetServiceId() != wire.GetResourceId() || input.GetApplicationId() != "" ||
		input.GetPlacementId() != "" || input.GetSlot() != 0 || input.GetRestartOrdinal() != 0 ||
		resourceErr != nil || revisionErr != nil {
		return runtime.KubernetesRetirement{}, workcodec.ErrWorkDenied
	}
	return runtime.NewKubernetesRetirement(runtime.KubernetesRetirementSpec{
		Ref:        work.ResourceRef{ID: resource, Generation: work.Generation(wire.ResourceGeneration), Fence: work.ResourceFence(wire.ResourceFence)},
		RevisionID: revision, DrainTimeout: time.Duration(input.GetDrainTimeoutSeconds()) * time.Second,
	})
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
		RevisionID: revisionID, Repository: image.GetRepository(), Digest: work.Digest(image.GetDigest()), Replicas: 1, RestartOrdinal: input.GetRestartOrdinal(),
	}
	switch input.GetKubernetesStage() {
	case workcodec.KubernetesStageUnspecified:
		return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
	case workcodec.KubernetesPrepare:
		spec.Stage = runtime.KubernetesPrepare
	case workcodec.KubernetesShift:
		spec.Stage = runtime.KubernetesShift
	case workcodec.KubernetesRestart:
		spec.Stage = runtime.KubernetesRestart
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
		number, valid := boundedUint16(port.GetPort())
		if !valid || (port.GetProtocol() != "" && port.GetProtocol() != "TCP") {
			return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
		}
		spec.Ports = append(spec.Ports, runtime.KubernetesPort{Name: port.GetName(), Port: number})
	}
	for _, label := range settings.GetRequiredNodeLabels() {
		spec.RequiredNodeLabels = append(spec.RequiredNodeLabels, runtime.KubernetesNodeLabel{Key: label.GetKey(), Value: label.GetValue()})
	}
	for _, entry := range settings.GetEnvironment() {
		spec.Environment = append(spec.Environment, runtime.KubernetesEnvironment{Key: entry.GetKey(), Value: entry.GetValue()})
	}
	if probe := settings.GetReadiness(); probe != nil {
		interval, timeout := probe.GetIntervalSeconds(), probe.GetTimeoutSeconds()
		if probe.GetPort() != 0 || interval > 300 || timeout > 60 {
			return runtime.KubernetesRevision{}, workcodec.ErrWorkDenied
		}
		spec.Readiness = runtime.KubernetesReadiness{
			Path: probe.GetHttpPath(), IntervalSeconds: int32(interval), TimeoutSeconds: int32(timeout),
		}
	}
	return runtime.NewKubernetesRevision(spec)
}

func unsupportedKubernetesSettings(wire *workcodec.SignedEnvelope) bool {
	settings := wire.Input.GetEnsureRevision().GetSettings()
	return settings.GetCpuRequestMillis() != 0 || settings.GetCpuLimitMillis() != 0 ||
		settings.GetMemoryRequestBytes() != 0 || settings.GetMemoryLimitBytes() != 0 ||
		settings.GetLiveness() != nil || settings.GetStartup() != nil ||
		settings.GetAvailability() != "" && settings.GetAvailability() != "stateless"
}
