package postgres

import (
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

type registryPullApproval struct {
	Registry, Version work.ID
	Generation        work.Generation
}

func (tx *tenantTx) reviewPrivatePull(ctx context.Context, placements []sqlgen.ReadDeployPlacementsRow, artifacts []sqlgen.ResolveDeployRevisionRow,
	source *ports.DeploymentSource) (registryPullApproval, error) {
	var pull registryPullApproval
	switch {
	case source != nil && source.PullCredential != (work.ID{}):
		pull = registryPullApproval{source.Registry, source.PullCredential, source.RegistryGeneration}
	case len(artifacts) == 1:
		artifact := artifacts[0]
		var version pgtype.UUID
		err := tx.raw.QueryRow(ctx, `
SELECT pull_version_id FROM registry_accounts WHERE (org_id,id,generation)=($1,$2,$3)`,
			tx.org(), artifact.RegistryID, artifact.RegistryGeneration).Scan(&version)
		if err != nil {
			return registryPullApproval{}, rowError("could not resolve revision pull credential", err)
		}
		if version.Valid {
			pull = registryPullApproval{artifact.RegistryID.Bytes, version.Bytes, work.Generation(unsignedCounter(artifact.RegistryGeneration))}
		}
	}
	if pull.Version != (work.ID{}) && slices.ContainsFunc(placements, func(p sqlgen.ReadDeployPlacementsRow) bool {
		return p.GRuntime != "docker"
	}) {
		return registryPullApproval{}, errcode.RUN002
	}
	return pull, nil
}

func (tx *tenantTx) approveRegistryPull(ctx context.Context, operation pgtype.UUID, pull registryPullApproval) error {
	if pull.Version == (work.ID{}) {
		return nil
	}
	tag, err := tx.raw.Exec(ctx, `
INSERT INTO approved_registry_pulls (org_id,operation_id,registry_id,registry_generation,version_id)
SELECT r.org_id,$2,r.id,r.generation,r.pull_version_id
FROM registry_accounts r JOIN secret_versions v ON (v.org_id,v.id)=(r.org_id,r.pull_version_id)
WHERE (r.org_id,r.id,r.generation,r.pull_version_id)=($1,$3,$4,$5)
  AND v.revoked_at IS NULL AND v.purpose='registry-pull'`, tx.org(), operation, postgresID(pull.Registry),
		signedStepGeneration(uint64(pull.Generation)), postgresID(pull.Version))
	if err != nil {
		return databaseError("could not store approved registry pull", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.PLAN003
	}
	return nil
}

func (tx *tenantTx) checkRestartPull(ctx context.Context, app work.ID, review deploy.RestartReview) error {
	revisions := make([]pgtype.UUID, 0, len(review.Changes))
	for _, change := range review.Changes {
		revisions = append(revisions, postgresID(change.Revision))
	}
	var private bool
	err := tx.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM revision_artifacts ra
    JOIN artifact_submissions artifact ON (artifact.org_id,artifact.id)=(ra.org_id,ra.artifact_id)
    JOIN registry_accounts registry ON (registry.org_id,registry.id)=(artifact.org_id,artifact.registry_id)
    WHERE (ra.org_id,ra.application_id)=($1,$2) AND ra.revision_id=ANY($3::uuid[]) AND registry.pull_version_id IS NOT NULL
)`, tx.org(), postgresID(app), revisions).Scan(&private)
	if err != nil {
		return databaseError("could not check restart image pull policy", err)
	}
	if private {
		return errcode.RUN002
	}
	return nil
}

const registryPullApprovalJoin = `
LEFT JOIN approved_registry_pulls pull ON (pull.org_id,pull.operation_id)=(o.org_id,o.id)
LEFT JOIN secret_versions pull_version ON (pull_version.org_id,pull_version.id)=(pull.org_id,pull.version_id)
    AND pull_version.purpose='registry-pull' AND pull_version.revoked_at IS NULL
`

const registryPullApprovalPredicate = `
AND ((pull.version_id IS NULL AND registry.pull_version_id IS NULL AND NOT stage.pull_step)
  OR (stage.lifecycle AND (pull.registry_id,pull.registry_generation,pull.version_id)
                          =(registry.id,registry.generation,registry.pull_version_id)
      AND pull_version.id IS NOT NULL))
`
