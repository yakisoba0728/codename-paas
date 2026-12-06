package executor

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

// DockerRevisionBinder projects authorized single-replica Docker work.
type DockerRevisionBinder struct {
	Target                    runtime.TargetRef
	Installation              work.ID
	LegacyApplicationResource bool
	Verify                    func(context.Context, string, []byte, []byte) error
}

func (b DockerRevisionBinder) Bind(ctx context.Context, wire *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if b.Target.Kind != work.RuntimeDocker || wire.GetScope() != workcodec.EnvironmentWorkScope {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	key, err := verifyRuntimeWork(ctx, wire, b.Target, b.Installation, workcodec.ServerTarget, workcodec.WorkloadRole, b.Verify)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	if wire.GetInput().GetDeliverSecret() != nil {
		if workcodec.IsDockerSecretDelivery(wire) {
			return workcodec.BindDockerSecretDelivery(wire)
		}
		return workcodec.BindImagePullDelivery(wire)
	}
	var action runtime.DockerAction
	if wire.GetInput().GetRetireRevision() != nil {
		action, err = b.retirement(wire, key)
	} else {
		action, err = b.revision(wire, key)
	}
	if err != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	return runtime.BindVerifiedEnvelope(key, b.Target, action, work.Digest(wire.WorkDigest))
}

func (b DockerRevisionBinder) revision(wire *workcodec.SignedEnvelope, key work.WorkKey) (runtime.DockerAction, error) {
	input := wire.GetInput().GetEnsureRevision()
	image, settings := input.GetImage(), input.GetSettings()
	ports := input.GetPorts()
	resource := wire.GetResourceId()
	legacy := b.LegacyApplicationResource && input.GetApplicationId() == resource
	if input == nil || (input.GetServiceId() != resource && !legacy) || len(ports) != 1 ||
		len(image.GetDigest()) != len(work.Digest{}) ||
		input.GetKubernetesStage() != workcodec.KubernetesStageUnspecified || input.GetExpectedActiveRevisionId() != "" ||
		len(input.GetVolumes()) != 0 || unsupportedDockerSettings(wire) {
		return runtime.DockerAction{}, workcodec.ErrWorkDenied
	}
	port, valid := boundedUint16(ports[0].GetPort())
	protocol := ports[0].GetProtocol()
	if !valid || (protocol != "" && protocol != "TCP" && protocol != "tcp") || settings.GetNamespace() != "" {
		return runtime.DockerAction{}, workcodec.ErrWorkDenied
	}
	placement, err := b.placement(wire, key, input.GetApplicationId(), input.GetRevisionId())
	if err != nil {
		return runtime.DockerAction{}, err
	}
	if input.GetPlacementId() != "" {
		placement.Docker.PlacementID, err = work.ParseID(input.GetPlacementId())
		if err != nil {
			return runtime.DockerAction{}, err
		}
	}
	placement.Docker.Slot = input.GetSlot()
	placement.ImageDigest = work.Digest(image.GetDigest())
	placement.RestartOrdinal = input.GetRestartOrdinal()
	placement.Docker.Operation = runtime.DockerEnsure
	placement.Docker.Repository = image.GetRepository()
	placement.Docker.Port = port
	placement.Docker.Replicas = 1
	pull, err := dockerImagePull(wire, placement)
	if err != nil {
		return runtime.DockerAction{}, err
	}
	placement.Docker.Pull = pull
	if err := bindDockerSecrets(wire, placement.Docker, legacy); err != nil {
		return runtime.DockerAction{}, err
	}
	return runtime.NewDockerAction(placement)
}

func bindDockerSecrets(wire *workcodec.SignedEnvelope, spec *runtime.DockerPlacement, legacy bool) error {
	refs, err := workcodec.DockerRuntimeSecrets(wire.GetInput().GetEnsureRevision())
	if err != nil || len(refs) != 0 && legacy {
		return workcodec.ErrWorkDenied
	}
	if len(refs) == 0 {
		return nil
	}
	project, err := work.ParseID(wire.GetProjectId())
	if err != nil {
		return err
	}
	spec.Secrets = refs
	spec.SecretScope = runtime.DockerSecretScope{Project: project, Trust: work.Generation(wire.TrustGeneration),
		Enrollment: work.Generation(wire.EnrollmentGeneration)}
	return nil
}

func dockerImagePull(wire *workcodec.SignedEnvelope, placement runtime.ResolvedPlacement) (runtime.DockerImagePull, error) {
	credential := wire.GetInput().GetEnsureRevision().GetImage().GetCredentialVersionId()
	if credential == "" {
		return runtime.DockerImagePull{}, nil
	}
	version, versionErr := work.ParseID(credential)
	project, projectErr := work.ParseID(wire.GetProjectId())
	digest, err := workcodec.PullImageDigest(placement.Docker.Repository, placement.ImageDigest, version)
	if versionErr != nil || projectErr != nil || err != nil || wire.Step == 0 || placement.Resource.ID.String() != wire.GetInput().GetEnsureRevision().GetServiceId() {
		return runtime.DockerImagePull{}, workcodec.ErrWorkDenied
	}
	return runtime.DockerImagePull{Project: project, Version: version, ImageReference: digest,
		Trust: work.Generation(wire.TrustGeneration), Enrollment: work.Generation(wire.EnrollmentGeneration)}, nil
}

func (b DockerRevisionBinder) retirement(wire *workcodec.SignedEnvelope, key work.WorkKey) (runtime.DockerAction, error) {
	input := wire.GetInput().GetRetireRevision()
	if input.GetServiceId() != wire.GetResourceId() || input.GetNamespace() != "" {
		return runtime.DockerAction{}, workcodec.ErrWorkDenied
	}
	placement, err := b.placement(wire, key, input.GetApplicationId(), input.GetRevisionId())
	if err != nil {
		return runtime.DockerAction{}, err
	}
	placement.Docker.Operation = runtime.DockerRetire
	placement.Docker.DrainTimeout = time.Duration(input.GetDrainTimeoutSeconds()) * time.Second
	placement.RestartOrdinal = input.GetRestartOrdinal()
	return runtime.NewDockerAction(placement)
}

func (b DockerRevisionBinder) placement(wire *workcodec.SignedEnvelope, key work.WorkKey, app, revisionID string) (runtime.ResolvedPlacement, error) {
	resource, resourceErr := work.ParseID(wire.GetResourceId())
	environment, environmentErr := work.ParseID(wire.GetEnvironmentId())
	application, applicationErr := work.ParseID(app)
	revision, revisionErr := work.ParseID(revisionID)
	if resourceErr != nil || environmentErr != nil || applicationErr != nil || revisionErr != nil {
		return runtime.ResolvedPlacement{}, workcodec.ErrWorkDenied
	}
	return runtime.ResolvedPlacement{
		Resource: runtime.ResourceRef{ID: resource, Generation: work.Generation(wire.GetResourceGeneration()), Fence: work.ResourceFence(wire.GetResourceFence())},
		Target:   b.Target, ApplicationID: application, RevisionID: revision,
		Docker: &runtime.DockerPlacement{
			InstallationID: key.InstallationID, OrganizationID: key.OrganizationID, EnvironmentID: environment,
		},
	}, nil
}

func unsupportedDockerSettings(wire *workcodec.SignedEnvelope) bool {
	settings := wire.GetInput().GetEnsureRevision().GetSettings()
	return settings.GetCpuRequestMillis() != 0 || settings.GetCpuLimitMillis() != 0 ||
		settings.GetMemoryRequestBytes() != 0 || settings.GetMemoryLimitBytes() != 0 ||
		len(settings.GetRequiredNodeLabels()) != 0 || len(settings.GetEnvironment()) != 0 || settings.GetReadiness() != nil || settings.GetLiveness() != nil ||
		settings.GetStartup() != nil || settings.GetAvailability() != "" && settings.GetAvailability() != "stateless"
}
