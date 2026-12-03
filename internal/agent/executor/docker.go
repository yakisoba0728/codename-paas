package executor

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

// DockerRevisionBinder projects authorized single-replica Docker work.
type DockerRevisionBinder struct {
	Target       runtime.TargetRef
	Installation work.ID
	Verify       func(context.Context, string, []byte, []byte) error
}

func (b DockerRevisionBinder) Bind(ctx context.Context, wire *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if b.Target.Kind != work.RuntimeDocker || wire.GetScope() != workcodec.EnvironmentWorkScope {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	key, err := verifyRuntimeWork(ctx, wire, b.Target, b.Installation, workcodec.ServerTarget, workcodec.WorkloadRole, b.Verify)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	action, err := b.revision(wire, key)
	if err != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	return runtime.BindVerifiedEnvelope(key, b.Target, action, work.Digest(wire.WorkDigest))
}

func (b DockerRevisionBinder) revision(wire *workcodec.SignedEnvelope, key work.WorkKey) (runtime.DockerAction, error) {
	input := wire.GetInput().GetEnsureRevision()
	image, settings := input.GetImage(), input.GetSettings()
	ports := input.GetPorts()
	if input == nil || input.GetServiceId() != wire.GetResourceId() || len(ports) != 1 ||
		len(image.GetDigest()) != len(work.Digest{}) || image.GetCredentialVersionId() != "" ||
		input.GetKubernetesStage() != workcodec.KubernetesStageUnspecified || input.GetExpectedActiveRevisionId() != "" ||
		len(input.GetSecrets()) != 0 || len(input.GetVolumes()) != 0 || unsupportedDockerSettings(wire) {
		return runtime.DockerAction{}, workcodec.ErrWorkDenied
	}
	port, valid := boundedUint16(ports[0].GetPort())
	protocol := ports[0].GetProtocol()
	if !valid || (protocol != "" && protocol != "TCP") || settings.GetNamespace() != "" {
		return runtime.DockerAction{}, workcodec.ErrWorkDenied
	}
	resource, resourceErr := work.ParseID(wire.GetResourceId())
	environment, environmentErr := work.ParseID(wire.GetEnvironmentId())
	application, applicationErr := work.ParseID(input.GetApplicationId())
	revision, revisionErr := work.ParseID(input.GetRevisionId())
	if resourceErr != nil || environmentErr != nil || applicationErr != nil || revisionErr != nil {
		return runtime.DockerAction{}, workcodec.ErrWorkDenied
	}
	return runtime.NewDockerAction(runtime.ResolvedPlacement{
		Resource: runtime.ResourceRef{ID: resource, Generation: work.Generation(wire.GetResourceGeneration()), Fence: work.ResourceFence(wire.GetResourceFence())},
		Target:   b.Target, ApplicationID: application, RevisionID: revision, ImageDigest: work.Digest(image.GetDigest()),
		Docker: &runtime.DockerPlacement{
			InstallationID: key.InstallationID, OrganizationID: key.OrganizationID, EnvironmentID: environment,
			Operation: runtime.DockerEnsure, Repository: image.GetRepository(), Port: port, Replicas: 1,
		},
	})
}

func unsupportedDockerSettings(wire *workcodec.SignedEnvelope) bool {
	settings := wire.GetInput().GetEnsureRevision().GetSettings()
	return settings.GetCpuRequestMillis() != 0 || settings.GetCpuLimitMillis() != 0 ||
		settings.GetMemoryRequestBytes() != 0 || settings.GetMemoryLimitBytes() != 0 ||
		len(settings.GetEnvironment()) != 0 || settings.GetReadiness() != nil || settings.GetLiveness() != nil ||
		settings.GetStartup() != nil || settings.GetAvailability() != "" && settings.GetAvailability() != "stateless"
}
