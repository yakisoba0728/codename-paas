package bootstrap

import (
	"math"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func bindDockerRevision(envelope *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	revision := envelope.GetInput().GetEnsureRevision()
	if !supportedDockerRevision(revision) || envelope.TargetKind != workcodec.ServerTarget || envelope.Role != workcodec.WorkloadRole {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	port := revision.Ports[0].Port
	if port == 0 || port > math.MaxUint16 {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	target := work.TargetRef{Kind: work.RuntimeDocker, AgentID: wireID(envelope.AgentId), TargetID: wireID(envelope.TargetId)}
	resource := work.ResourceRef{ID: wireID(envelope.ResourceId), Generation: work.Generation(envelope.ResourceGeneration), Fence: work.ResourceFence(envelope.ResourceFence)}
	key := work.WorkKey{InstallationID: wireID(envelope.InstallationId), OrganizationID: wireID(envelope.OrgId),
		OperationID: wireID(envelope.OperationId), Step: work.StepNumber(envelope.Step), TargetID: target.TargetID}
	action, err := runtime.NewDockerAction(runtime.ResolvedPlacement{
		Target: target, Resource: resource, ApplicationID: wireID(revision.ApplicationId),
		RevisionID: wireID(revision.RevisionId), ImageDigest: work.Digest(revision.Image.Digest), RestartOrdinal: revision.RestartOrdinal,
		Docker: &runtime.DockerPlacement{
			InstallationID: key.InstallationID, OrganizationID: key.OrganizationID, EnvironmentID: wireID(envelope.EnvironmentId),
			Operation: runtime.DockerEnsure, Repository: revision.Image.Repository, Replicas: 1, Port: uint16(port),
		},
	})
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	if len(envelope.WorkDigest) != len(work.Digest{}) {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	return runtime.BindVerifiedEnvelope(key, target, action, work.Digest(envelope.WorkDigest))
}

func supportedDockerRevision(revision *workcodec.DockerRevision) bool {
	settings := revision.GetSettings()
	image := revision.GetImage()
	return revision != nil && revision.Slot != 0 && image != nil && len(image.Digest) == len(work.Digest{}) &&
		image.CredentialVersionId == "" && len(revision.Secrets) == 0 && len(revision.Volumes) == 0 &&
		len(revision.Ports) == 1 && revision.Ports[0] != nil &&
		revision.Ports[0].Protocol == "tcp" && (settings == nil || workcodec.Equal(settings, &workcodec.WorkloadSettings{}))
}

func wireID(raw string) work.ID {
	id, _ := work.ParseID(raw)
	return id
}
