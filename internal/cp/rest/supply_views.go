package rest

import (
	"math"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func supplyGeneration(generation work.Generation) int64 {
	if generation > math.MaxInt64 {
		return 0
	}
	return int64(generation)
}

func buildPoolView(org server.UID, r ports.BuildPoolRecord) server.BuildPool {
	refs := make([]server.UID, 0, len(r.Servers))
	for _, id := range r.Servers {
		refs = append(refs, server.UID(id))
	}
	return server.BuildPool{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "BuildPool",
		Metadata: server.OrganizationMetadata{Org: org, Uid: server.UID(r.ID), Name: r.Name,
			Generation: supplyGeneration(r.Generation), ResourceVersion: strconv.FormatUint(uint64(r.Generation), 10),
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt},
		Spec: server.BuildPoolSpec{Architecture: server.BuildPoolSpecArchitecture(r.Architecture),
			MaxConcurrent: r.MaxConcurrent, ServerRefs: refs},
		Status: &server.BuildPoolStatus{Phase: server.CommonPhasePending, Conditions: []server.Condition{}},
	}
}

func artifactView(ref model.ScopeRef, r ports.ArtifactRecord) server.Artifact {
	platforms := make([]server.ArtifactSpecPlatforms, 0, len(r.Platforms))
	for _, platform := range r.Platforms {
		platforms = append(platforms, server.ArtifactSpecPlatforms(platform))
	}
	return server.Artifact{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Artifact",
		Metadata: server.EnvironmentMetadata{Org: server.UID(ref.OrganizationID), Project: server.UID(ref.ProjectID),
			Environment: server.UID(ref.EnvironmentID), Uid: server.UID(r.ID), Name: r.Name,
			Generation: 1, ResourceVersion: "1", CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt},
		Status: &server.ArtifactStatus{Phase: server.CommonPhaseReady, ObservedGeneration: 1, Conditions: []server.Condition{}},
		Spec:   server.ArtifactSpec{Digest: "sha256:" + r.Digest.String(), Platforms: platforms, SourceSha: r.SourceSHA},
	}
}

func registryView(r ports.RegistryRecord) server.RegistrySummary {
	return server.RegistrySummary{Uid: server.UID(r.ID), Name: r.Name, Origin: r.Origin, Repository: r.Repository}
}

func sourceView(r ports.SourceRecord, webhookAvailable bool) server.GitHubSourceSummary {
	view := server.GitHubSourceSummary{Uid: server.UID(r.ID), Name: r.Name, RepositoryId: r.RepositoryID,
		ApprovedBranch: server.UntrustedBlock{Source: "github.branch", Text: r.Branch, Untrusted: true}}
	if webhookAvailable {
		view.WebhookPath = new(strings.Replace(webhookPath, "{hookId}", r.ID.String(), 1))
	}
	return view
}

func secretView(org work.ID, r ports.SecretRecord) server.SecretRef {
	metadataGeneration := supplyGeneration(r.Generation)
	var observed int
	if metadataGeneration <= math.MaxInt {
		observed = int(metadataGeneration)
	}
	status := &server.SecretRefStatus{ObservedGeneration: observed, Phase: server.CommonPhasePending,
		NeedsReview: &r.NeedsReview, Conditions: []server.Condition{}}
	if len(r.Applications) != 0 {
		usedBy := make([]server.SubjectRef, 0, len(r.Applications))
		for _, app := range r.Applications {
			usedBy = append(usedBy, server.SubjectRef{Uid: server.UID(app), Kind: "Application"})
		}
		status.UsedBy = &usedBy
	}
	if r.Version != 0 {
		status.Version = &r.Version
		if !r.NeedsReview {
			status.Phase = server.CommonPhaseReady
		}
	}
	return server.SecretRef{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "SecretRef",
		Metadata: server.ScopedMetadata{Org: supplyID(org), Project: supplyID(r.Project), Environment: supplyID(r.Environment),
			Uid: server.UID(r.ID), Name: r.ID.String(), Generation: metadataGeneration,
			ResourceVersion: strconv.FormatUint(uint64(r.Generation), 10), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt},
		Spec: server.SecretRefSpec{Key: r.Name, Version: status.Version}, Status: status,
	}
}
