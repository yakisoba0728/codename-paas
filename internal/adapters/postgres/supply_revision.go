package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (s SupplyIntake) registerSupplyRevision(ctx context.Context, db *tenantTx, approved approvedSupply,
	digest work.Digest, platforms []string) (work.ID, error) {
	job, row := approved.job, approved.row
	var sourceSHA pgtype.Text
	if git := job.Source.Git; git != nil {
		sourceSHA = pgtype.Text{String: git.Revision.Commit, Valid: true}
	}
	artifact, err := s.supplyArtifact(ctx, db, approved, digest, sourceSHA, platforms)
	if err != nil {
		return work.ID{}, err
	}
	build := postgresID(job.VerifiedBuild)
	bindings := make([][3]string, 0, len(job.Source.Secrets))
	for _, secret := range job.Source.Secrets {
		bindings = append(bindings, [3]string{secret.Service.String(), secret.Binding.VersionID.String(), string(secret.Binding.Purpose)})
	}
	secretMatch, err := json.Marshal(bindings)
	if err != nil {
		return work.ID{}, err
	}
	versions, err := db.snapshotRuntimeSecretVersions(ctx, job)
	if err != nil {
		return work.ID{}, err
	}
	versionMatch, err := json.Marshal(versions)
	if err != nil {
		return work.ID{}, err
	}
	existing, err := db.queries.FindSupplyRevision(ctx, sqlgen.FindSupplyRevisionParams{
		OrgID: db.org(), ApplicationID: row.SubjectID, ArtifactID: postgresID(artifact),
		SpecDigest: approved.source.AppSpecDigest, SourceSha: sourceSHA, BuildRef: build, Secrets: secretMatch, RuntimeVersions: versionMatch,
	})
	if err == nil {
		return existing.Bytes, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return work.ID{}, databaseError("could not check for existing supplied revision", err)
	}
	revision, err := s.ids.New()
	if err != nil {
		return work.ID{}, err
	}
	immutableSpec, err := withRuntimeSecretVersions(approved.source.Spec, versionMatch)
	if err != nil {
		return work.ID{}, err
	}
	err = db.queries.InsertSupplyRevision(ctx, sqlgen.InsertSupplyRevisionParams{
		OrgID: db.org(), ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID, ApplicationID: row.SubjectID,
		ID: postgresID(revision), SpecDigest: approved.source.AppSpecDigest, ImmutableSpec: immutableSpec,
		SourceSha: sourceSHA, OriginOperationID: rowID(job), OriginPlanID: row.PlanID, VerifiedBuildRef: build,
	})
	if err != nil {
		return work.ID{}, databaseError("could not register immutable supplied revision", err)
	}
	err = db.queries.LinkSupplyRevisionArtifact(ctx, sqlgen.LinkSupplyRevisionArtifactParams{
		OrgID: db.org(), ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID, ApplicationID: row.SubjectID,
		RevisionID: postgresID(revision), ArtifactID: postgresID(artifact),
	})
	if err != nil {
		return work.ID{}, databaseError("could not link immutable supplied revision", err)
	}
	if err := db.insertSupplySecrets(ctx, row, postgresID(revision), job.Source.Secrets); err != nil {
		return work.ID{}, err
	}
	return revision, nil
}

func (s SupplyIntake) supplyArtifact(ctx context.Context, db *tenantTx, approved approvedSupply,
	digest work.Digest, sourceSHA pgtype.Text, platforms []string) (work.ID, error) {
	row := approved.row
	registry := postgresID(approved.job.Source.Registry)
	result, err := db.queries.FindSupplyArtifact(ctx, sqlgen.FindSupplyArtifactParams{
		OrgID: db.org(), ApplicationID: row.SubjectID, RegistryID: registry, Digest: digest[:],
	})
	if err == nil {
		slices.Sort(result.Platforms)
		if !slices.Equal(result.Platforms, platforms) {
			return work.ID{}, errcode.WORK001
		}
		return result.ID.Bytes, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return work.ID{}, databaseError("could not lookup supplied artifact", err)
	}
	id := approved.job.Artifact
	if id == (work.ID{}) {
		id, err = s.ids.New()
		if err != nil {
			return work.ID{}, err
		}
	}
	count, err := db.queries.WriteSupplyArtifact(ctx, sqlgen.WriteSupplyArtifactParams{
		OrgID: db.org(), ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID, ApplicationID: row.SubjectID,
		ID: postgresID(id), RegistryID: registry, Digest: digest[:], SourceSha: sourceSHA, Platforms: platforms,
	})
	return id, affected("could not register supplied artifact", count, err)
}

func (s SupplyIntake) activateSupplyRelease(ctx context.Context, db *tenantTx, approved approvedSupply, revision work.ID) error {
	job, row := approved.job, approved.row
	intent := deploymentIntent{Revision: revision, Placements: approved.review.Intent.Placements, Pull: approved.review.Intent.Pull}
	plan := model.ChangePlan{ID: model.PlanID(row.PlanID.Bytes), Scope: job.Scope, BaseGeneration: work.Generation(unsignedCounter(row.PlanBaseGeneration))}
	if err := db.insertRelease(ctx, plan, job.Application, intent); err != nil {
		return err
	}
	notice, err := s.ids.New()
	if err != nil {
		return err
	}
	if err := db.InsertNotice(ctx, ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: job.Ref.Organization, OutboxID: notice},
		OperationID: job.Ref.Operation, TrustGeneration: job.Ref.TrustGeneration, Step: 2,
	}); err != nil {
		return err
	}
	fields, _ := json.Marshal(map[string]string{"revision": revision.String(), "repository": job.Source.Repository})
	return databaseError("could not audit supplied revision", db.queries.WriteTenantAudit(ctx, sqlgen.WriteTenantAuditParams{
		OrgID: db.org(), SubjectActor: postgresID(work.ID(s.principal.ID())), OperationID: rowID(job),
		RequestID: rowID(job), Action: "operation.register-revision", Result: "completed", SafeFields: fields,
	}))
}
